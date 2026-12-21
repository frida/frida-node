import { expect } from "chai";
import frida, { type FridaError } from "frida";
import "mocha";

declare function gc(): void;

describe("Errors", function () {
    afterEach(gc);

    it("should expose the Frida error code", async () => {
        const device = await frida.getLocalDevice();

        const e = await captureFridaError(() => device.attach(0x7fffffff));

        expect(e).to.be.instanceOf(Error);
        expect(e.name).to.equal("Error");
        expect(e.code).to.equal("process-not-found");
    });

    it("should expose cancellation as a code", async () => {
        const device = await frida.getLocalDevice();
        const cancellable = new frida.Cancellable();
        cancellable.cancel();

        const e = await captureFridaError(() => device.enumerateProcesses({}, cancellable));

        expect(e.code).to.equal("cancelled");
    });

    it("should leave the code unset for non-Frida errors", async () => {
        const e = await captureError(() => {
            new frida.EndpointParameters({ address: "127.0.0.1", certificate: "/nonexistent/frida-test-cert.pem" });
        });

        expect(e).to.be.instanceOf(Error);
        expect(e.message).to.contain("/nonexistent/frida-test-cert.pem");
        expect(e).not.to.have.property("code");
    });

    it("should set the code on errors thrown by the TypeScript facade", async () => {
        const device = await frida.getLocalDevice();

        const e = await captureFridaError(() => device.getProcess("frida-test-no-such-process-*-xyz"));

        expect(e.code).to.equal("process-not-found");
    });

    it("should pass the code of JavaScript errors on to frida-core", async () => {
        const e = await authenticateAgainstPortalThrowing(() => Object.assign(new Error("Rejected by test"), { code: "permission-denied" }));
        expect(e.message).to.equal("Rejected by test");
        expect(e.code).to.equal("permission-denied");
    });

    it("should fall back to invalid-argument for JavaScript errors without a known code", async () => {
        for (const code of [undefined, 42, "no-such-code"]) {
            const e = await authenticateAgainstPortalThrowing(() => Object.assign(new Error("Rejected by test"), { code }));
            expect(e.message).to.equal("Rejected by test");
            expect(e.code).to.equal("invalid-argument");
        }
    });

    it("should tolerate JavaScript errors with a throwing code getter", async () => {
        const unhandled: unknown[] = [];
        const onUnhandledRejection = (reason: unknown) => unhandled.push(reason);
        process.on("unhandledRejection", onUnhandledRejection);
        try {
            const e = await authenticateAgainstPortalThrowing(() => {
                return Object.defineProperty(new Error("Rejected by test"), "code", {
                    get() {
                        throw new Error("Getter failed");
                    },
                });
            });
            expect(e.message).to.equal("Rejected by test");
            expect(e.code).to.equal("invalid-argument");

            await new Promise(resolve => setImmediate(resolve));
            expect(unhandled).to.be.empty;
        } finally {
            process.off("unhandledRejection", onUnhandledRejection);
        }
    });
});

async function authenticateAgainstPortalThrowing(makeError: () => Error): Promise<frida.FridaError> {
    const controlPort = 27099;

    const portal = new frida.PortalService({
        clusterParams: new frida.EndpointParameters({ address: "127.0.0.1", port: 27098 }),
        controlParams: new frida.EndpointParameters({
            address: "127.0.0.1",
            port: controlPort,
            authentication: {
                scheme: "callback",
                async callback() {
                    throw makeError();
                },
            },
        }),
    });
    await portal.start();

    const manager = new frida.DeviceManager();
    try {
        return await captureFridaError(async () => {
            const device = await manager.addRemoteDevice(`127.0.0.1:${controlPort}`, { token: "secret" });
            await device.enumerateProcesses();
        });
    } finally {
        await manager.close();
        await portal.stop();
    }
}

async function captureFridaError(operation: () => unknown): Promise<FridaError> {
    const e = await captureError(operation);
    expect(e).to.have.property("code");
    return e as FridaError;
}

async function captureError(operation: () => unknown): Promise<Error> {
    try {
        await operation();
    } catch (e) {
        return e as Error;
    }
    throw new Error("Expected operation to fail");
}

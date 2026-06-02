Java.perform(function () {

    const TARGET_CLASS = "re.pwnme.MainActivity";
    const METHOD_NAME  = "gXftm3iswpkVgBNDUp";

    const AMOUNT = 1;
    const CTL    = 0x00;

    let fuzzed = false;

    const MainActivity = Java.use(TARGET_CLASS);

    function pad4(n) {
        return ("0000" + n).slice(-4);
    }

    function pad8(n) {
        return ("00000000" + n).slice(-8);
    }

    function toBytes(str) {
        const out = [];
        for (let i = 0; i < str.length; i++) {
            out.push(str.charCodeAt(i) & 0xff);
        }
        return out;
    }

    function hex(arr, start = 0) {
        let s = "";
        for (let i = start; i < arr.length; i++) {
            const v = arr[i] & 0xff;
            s += ("0" + v.toString(16)).slice(-2);
        }
        return s;
    }

    const original = MainActivity[METHOD_NAME];

    MainActivity[METHOD_NAME].implementation = function (bArr, b) {

        console.log("[*] Hooked method called");

        if (!fuzzed) {
            fuzzed = true;

            console.log("[*] Starting fuzzing 0000 → 9999");

            const suffix = pad8(AMOUNT);
            let hits = 0;

            for (let pin = 0; pin < 10000; pin++) {

                const inputStr = pad4(pin) + suffix;
                const buf = Java.array("byte", toBytes(inputStr));

                try {
                    const out = original.call(this, buf, CTL);
                    const b0 = out[0] & 0xff;

                    console.log(
                        `[PIN ${pad4(pin)}] -> r2c-${hex(out, 1)} (b0=0x${b0.toString(16)})`
                    );

                    if (b0 !== 0x51) {
                        hits++;
                        console.log(
                            `[HIT] PIN ${pad4(pin)} -> r2c-${hex(out, 1)}`
                        );
                    }

                } catch (e) {
                    console.log(`[ERROR] PIN ${pad4(pin)} -> ${e}`);
                }
            }

            console.log(`[*] Fuzzing completed. hits=${hits}/10000`);
        }

        return original.call(this, bArr, b);
    };

});
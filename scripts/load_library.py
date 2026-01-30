import gdb
import time

# --- Configuration ---
PORT = "1234"
TARGET_LIB = b"libnative-lib.so"
BREAKPOINT_SYMBOL = "__dl__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc"

def setup_and_run():
    # 1. Try to connect until successful
    print(f"[*] Waiting for gdbserver on port {PORT}...")
    connected = False
    while not connected:
        try:
            gdb.execute(f"target remote :{PORT}")
            connected = True
            print("[+] Connected!")
        except gdb.error:
            time.sleep(0.5) # Wait half a second before retrying

    # 2. Configure Environment
    gdb.execute("set follow-fork-mode child")
    gdb.execute("set detach-on-fork off")
    gdb.execute("set follow-exec-mode same")
    gdb.execute("set pagination off")

    # 3. Set the Breakpoint
    gdb.execute(f"break {BREAKPOINT_SYMBOL}")

    # 4. Define the automation logic
    def stop_handler(event):
        if isinstance(event, gdb.BreakpointEvent):
            try:
                rsi_val = gdb.parse_and_eval("$rsi")
                mem = gdb.selected_inferior().read_memory(rsi_val, 128).tobytes()
                
                if TARGET_LIB in mem:
                    print("\n" + "!"*60)
                    print(f"[+] TARGET DETECTED: {TARGET_LIB.decode()} is loading!")
                    print("!"*60 + "\n")
                    gdb.events.stop.disconnect(stop_handler)
                else:
                    gdb.execute("continue")
            except Exception:
                gdb.execute("continue")

    gdb.events.stop.connect(stop_handler)
    gdb.execute("continue")

setup_and_run()

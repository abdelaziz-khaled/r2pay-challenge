# Whitebox Cryptography Analysis - Complete Workflow Guide

This guide demonstrates the complete workflow for analyzing whitebox cryptographic implementations using the three specialized tools in this toolkit.

## Overview

The whitebox cryptography analysis toolkit consists of three integrated components:

1. **wb_data_extractor.py** - Extracts and identifies cryptographic tables from binary dumps
2. **wb_analyzer.py** - Performs advanced cryptographic analysis and generates attack recommendations
3. **wb_viewer.html** - Interactive visualization and exploration interface

## Step-by-Step Workflow

### Prerequisites

- Python 3.6+
- GDB with Python support (for memory dumping)
- Modern web browser (for visualization)

### Step 1: Dump the .data Section

First, you need to extract the `.data` section from the native library. This can be done using GDB during runtime analysis:

```bash
# Start the debugging session
gdb -x scripts/load_library.py

# Once the library is loaded, find the .data section
(gdb) info proc mappings
# Look for libnative-lib.so mappings

# Alternatively, use vmmap
(gdb) vmmap libnative-lib.so

# Dump the .data section
# Replace START_ADDR and END_ADDR with actual addresses
(gdb) dump binary memory wb_data.bin START_ADDR END_ADDR
```

**Example addresses** (these will vary based on ASLR):
```bash
(gdb) dump binary memory wb_data.bin 0x7ffff7a00000 0x7ffff7b00000
```

### Step 2: Extract and Analyze Tables

Use the extractor to identify cryptographic structures:

```bash
python3 scripts/wb_data_extractor.py wb_data.bin -o wb_tables.json
```

**Expected Output:**
```
[*] Reading wb_data.bin...
[*] Starting whitebox data analysis...
[*] Data size: 1048576 bytes
[+] Found 12 potential AES tables
[+] Found 8 potential XOR tables
[+] Found 45 lookup tables
[+] Key schedule found: True
[+] Overall entropy: 7.23
[*] Saving analysis to wb_tables.json...
[+] Analysis saved successfully

[+] Analysis complete!
```

**Options:**

- `-o OUTPUT` - Save analysis results to JSON file
- `-e OFFSET` - Extract specific table to separate file
- `-v` - Verbose output with detailed information

### Step 3: Perform Cryptographic Analysis

Analyze the extracted tables to identify attack vectors:

```bash
python3 scripts/wb_analyzer.py wb_tables.json -o wb_analysis.json
```

**Expected Output:**
```
============================================================
WHITEBOX CRYPTOGRAPHY ANALYSIS
============================================================

[*] Performing differential analysis...
[+] Found 12 differential patterns
[*] Analyzing table relationships...
[+] Found 5 table relationships
[*] Attempting key recovery...
[+] Found 4 key schedule candidates
[*] Analyzing entropy distribution...
[+] Entropy range: 6.85 - 7.98

============================================================
ATTACK RECOMMENDATIONS
============================================================
  1. Try differential power analysis (DPA) on S-box operations
  2. Attempt to unmask S-boxes using known plaintext attacks
  3. Analyze XOR table patterns for key material
  4. Extract key schedule and derive master key using AES key expansion
  5. Use dynamic analysis with controlled inputs to map table usage

[+] Analysis complete!
```

**Options:**

- `-a differential` - Only perform differential analysis
- `-a key_recovery` - Focus on key recovery attempts
- `-a all` - Comprehensive analysis (default)
- `-v` - Show detailed verbose output

### Step 4: Visualize and Explore

Open the interactive viewer to explore the data:

```bash
# Simply open in your browser
firefox scripts/wb_viewer.html
# or
google-chrome scripts/wb_viewer.html
```

In the viewer:

1. Click "📁 Load Analysis JSON" and select `wb_tables.json`
2. Browse the detected tables in the left sidebar
3. Click on any table to view detailed analysis
4. Examine entropy visualizations
5. Export individual tables for further analysis

## Advanced Usage

### Extracting Specific Tables

If you've identified a specific table of interest:

```bash
# Extract table at offset 0x1000
python3 scripts/wb_data_extractor.py wb_data.bin -e 0x1000
```

This creates `table_0x1000.bin` containing just that table's data.

### Focused Analysis

For targeted analysis of specific aspects:

```bash
# Focus on key recovery
python3 scripts/wb_analyzer.py wb_tables.json -a key_recovery -v

# Focus on differential analysis
python3 scripts/wb_analyzer.py wb_tables.json -a differential -v
```

### Integration with Existing Tools

Combine with other toolkit components:

```bash
# 1. Patch and prepare binary
python3 scripts/libnative_patcher.py

# 2. Load with GDB
gdb -x scripts/load_library.py

# 3. Trace execution
(gdb) source scripts/syscall_trace.py

# 4. Dump whitebox data
(gdb) dump binary memory wb_data.bin 0x... 0x...

# 5. Analyze whitebox implementation
python3 scripts/wb_data_extractor.py wb_data.bin -o wb_tables.json
python3 scripts/wb_analyzer.py wb_tables.json -o wb_analysis.json
```

### Understanding the Results

### Table Types

**AES_SBOX** (256 bytes)
- Standard or modified AES substitution boxes
- High entropy and 256 unique bytes indicates XOR-masked S-box
- Lower uniqueness suggests modified or partial S-box

**AES_TBOX** (1024 bytes)
- Combined SubBytes + ShiftRows + MixColumns operations
- Contains 256 32-bit values
- Common in table-based AES implementations

**XOR_TABLE**
- Used for encoding/obfuscation
- Characterized by balanced bit distribution
- Often chain multiple operations together

**LOOKUP_TABLE**
- Generic lookup structures
- Purpose determined by size and usage context
- Require dynamic analysis for full understanding

### Entropy Values

- **0.0 - 3.0**: Low entropy, likely constants or structured data
- **3.0 - 6.0**: Moderate entropy, may contain patterns
- **6.0 - 7.5**: High entropy, good candidate for crypto tables
- **7.5 - 8.0**: Maximum entropy, random or well-distributed data

### Attack Recommendations

The analyzer provides specific recommendations based on detected structures:

1. **Differential Analysis** - Compare table outputs with known inputs
2. **Known Plaintext Attacks** - Use controlled inputs to map table behavior
3. **Key Schedule Extraction** - Recover the master key from expanded keys
4. **Dynamic Tracing** - Monitor table access patterns during execution
5. **Algebraic Analysis** - Solve for embedded key material

## Tips and Best Practices

1. **Dump Multiple Sections**: Don't limit yourself to just `.data`
   - Try `.rodata`, `.bss`, and custom sections
   - Whitebox tables might be distributed across sections

2. **Compare Multiple Dumps**: Dump at different execution points
   - Tables might be initialized at runtime
   - Compare before/after key setup

3. **Use Debug Builds**: If available
   - Symbol information helps identify table locations
   - Easier to correlate with dynamic analysis

4. **Combine Static and Dynamic**: 
   - Use IDA/Ghidra for static structure
   - Use GDB for runtime state
   - Cross-reference findings

5. **Document Findings**: Keep notes on
   - Interesting offsets
   - Table relationships discovered
   - Attack attempts and results

## Troubleshooting

### "No tables found"

- Verify the dump contains actual data (check file size)
- Try dumping a larger memory region
- Check if data is compressed or encoded

### "Low entropy everywhere"

- You might have dumped uninitialized memory
- Ensure the library has been initialized
- Try dumping after cryptographic operations

### "Too many false positives"

- Use the `-v` verbose flag to inspect candidates
- Adjust thresholds in the source code if needed
- Focus on high-entropy, high-uniqueness tables first

## Example: Complete Analysis Session

```bash
# Session 1: Preparation and Dumping
$ gdb -x scripts/load_library.py
(gdb) continue
# ... library loads ...
(gdb) vmmap libnative-lib.so
(gdb) dump binary memory wb_data.bin 0x7ffff7a00000 0x7ffff7b00000
(gdb) quit

# Session 2: Analysis
$ python3 scripts/wb_data_extractor.py wb_data.bin -o wb_tables.json -v
$ python3 scripts/wb_analyzer.py wb_tables.json -o wb_analysis.json -v

# Session 3: Exploration
$ firefox scripts/wb_viewer.html
# Load wb_tables.json and explore interactively

# Session 4: Targeted Extraction
$ python3 scripts/wb_data_extractor.py wb_data.bin -e 0x200
# Analyze table_0x200.bin in hex editor or with custom tools
```

## Further Reading

- "White-Box Cryptography and an AES Implementation" by Chow et al.
- "Differential Computation Analysis: Hiding Your White-Box Designs is Not Enough" by Bos et al.
- OWASP Mobile Security Testing Guide - Whitebox Crypto section
- Academic papers on whitebox cryptanalysis techniques

---

**Note**: This toolkit is for educational and security research purposes. Always ensure you have proper authorization before analyzing any software.

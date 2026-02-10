#!/bin/bash
# Whitebox Analysis Quick Start Script
# This script demonstrates the complete workflow for whitebox cryptography analysis

set -e

echo "=========================================="
echo "Whitebox Cryptography Analysis Quick Start"
echo "=========================================="
echo ""

# Check if input file is provided
if [ $# -eq 0 ]; then
    echo "Usage: $0 <wb_data.bin>"
    echo ""
    echo "This script will:"
    echo "  1. Extract cryptographic tables from the binary dump"
    echo "  2. Perform cryptographic analysis"
    echo "  3. Generate visualization-ready output"
    echo ""
    echo "Example:"
    echo "  $0 wb_data.bin"
    echo ""
    exit 1
fi

INPUT_FILE="$1"
BASE_NAME=$(basename "$INPUT_FILE" .bin)
TABLES_JSON="${BASE_NAME}_tables.json"
ANALYSIS_JSON="${BASE_NAME}_analysis.json"

# Check if input file exists
if [ ! -f "$INPUT_FILE" ]; then
    echo "[!] Error: Input file '$INPUT_FILE' not found"
    exit 1
fi

echo "[1/3] Extracting cryptographic tables..."
echo "      Input: $INPUT_FILE"
echo "      Output: $TABLES_JSON"
python3 scripts/wb_data_extractor.py "$INPUT_FILE" -o "$TABLES_JSON"

echo ""
echo "[2/3] Performing cryptographic analysis..."
echo "      Input: $TABLES_JSON"
echo "      Output: $ANALYSIS_JSON"
python3 scripts/wb_analyzer.py "$TABLES_JSON" -o "$ANALYSIS_JSON"

echo ""
echo "[3/3] Results ready for visualization"
echo ""
echo "=========================================="
echo "Analysis Complete!"
echo "=========================================="
echo ""
echo "Generated files:"
echo "  - $TABLES_JSON (table extraction results)"
echo "  - $ANALYSIS_JSON (cryptographic analysis)"
echo ""
echo "Next steps:"
echo "  1. Open scripts/wb_viewer.html in your browser"
echo "  2. Load $TABLES_JSON to explore interactively"
echo "  3. Review $ANALYSIS_JSON for attack recommendations"
echo ""
echo "For detailed guidance, see WHITEBOX_GUIDE.md"
echo ""

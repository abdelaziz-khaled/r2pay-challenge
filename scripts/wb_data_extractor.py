#!/usr/bin/env python3
"""
Whitebox Data Extractor
=======================
Extracts and analyzes whitebox cryptographic tables from dumped .data sections.

Usage:
    python3 wb_data_extractor.py <input_file> [options]

Example:
    python3 wb_data_extractor.py wb_data.bin --output wb_tables.json
"""

import struct
import json
import sys
import argparse
from pathlib import Path
from typing import Dict, List, Tuple, Any


class WhiteboxExtractor:
    """Extract and analyze whitebox crypto tables from binary data."""
    
    def __init__(self, data: bytes):
        self.data = data
        self.size = len(data)
        self.tables = []
        self.analysis = {}
        
    def detect_aes_tables(self) -> List[Dict[str, Any]]:
        """
        Detect potential AES S-box or T-box tables.
        AES S-boxes are typically 256 bytes.
        AES T-boxes are typically 256 x 4 bytes = 1024 bytes.
        """
        tables = []
        
        # Look for 256-byte aligned structures (S-boxes)
        for offset in range(0, self.size - 256, 4):
            chunk = self.data[offset:offset + 256]
            
            # Check if this looks like an S-box:
            # - Should have diverse byte values
            # - Should have unique or mostly unique values
            unique_vals = len(set(chunk))
            
            if unique_vals >= 200:  # High entropy suggests S-box
                tables.append({
                    'type': 'AES_SBOX',
                    'offset': hex(offset),
                    'size': 256,
                    'unique_bytes': unique_vals,
                    'entropy': self.calculate_entropy(chunk)
                })
        
        # Look for 1024-byte aligned structures (T-boxes)
        for offset in range(0, self.size - 1024, 16):
            chunk = self.data[offset:offset + 1024]
            
            # T-boxes contain 256 32-bit values
            unique_dwords = len(set(struct.unpack('<256I', chunk)))
            
            if unique_dwords >= 200:  # High uniqueness suggests T-box
                tables.append({
                    'type': 'AES_TBOX',
                    'offset': hex(offset),
                    'size': 1024,
                    'unique_dwords': unique_dwords,
                    'entropy': self.calculate_entropy(chunk)
                })
        
        return tables
    
    def detect_xor_tables(self) -> List[Dict[str, Any]]:
        """
        Detect XOR tables used in whitebox implementations.
        These are typically arrays of bytes with specific patterns.
        """
        tables = []
        
        # Look for repeating patterns that might indicate XOR tables
        for offset in range(0, self.size - 512, 8):
            chunk = self.data[offset:offset + 512]
            
            # Check for patterns characteristic of XOR tables
            if self.has_xor_pattern(chunk):
                tables.append({
                    'type': 'XOR_TABLE',
                    'offset': hex(offset),
                    'size': 512,
                    'pattern_score': self.calculate_pattern_score(chunk)
                })
        
        return tables
    
    def detect_lookup_tables(self) -> List[Dict[str, Any]]:
        """
        Detect generic lookup tables.
        These can be various sizes and contain indexed data.
        """
        tables = []
        common_sizes = [128, 256, 512, 1024, 2048, 4096]
        
        for size in common_sizes:
            for offset in range(0, self.size - size, 16):
                chunk = self.data[offset:offset + size]
                
                entropy = self.calculate_entropy(chunk)
                
                # High entropy suggests a lookup table
                if entropy > 6.0:  # Threshold for "interesting" data
                    tables.append({
                        'type': 'LOOKUP_TABLE',
                        'offset': hex(offset),
                        'size': size,
                        'entropy': entropy
                    })
        
        return tables
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        import math
        
        if not data:
            return 0.0
        
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        entropy = 0.0
        length = len(data)
        
        for count in freq:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        
        return entropy
    
    def has_xor_pattern(self, data: bytes) -> bool:
        """Check if data has characteristics of XOR tables."""
        # XOR tables often have balanced bit distribution
        bit_counts = [0] * 8
        
        for byte in data[:256]:  # Sample first 256 bytes
            for i in range(8):
                if byte & (1 << i):
                    bit_counts[i] += 1
        
        # Check if bits are relatively balanced
        avg = sum(bit_counts) / 8
        variance = sum((count - avg) ** 2 for count in bit_counts) / 8
        
        return variance < (avg * 0.3)  # Low variance indicates balance
    
    def calculate_pattern_score(self, data: bytes) -> float:
        """Calculate a score indicating pattern strength."""
        # Look for repeating sequences
        pattern_score = 0.0
        
        for pattern_len in [4, 8, 16]:
            matches = 0
            for i in range(0, len(data) - pattern_len * 2, pattern_len):
                pattern = data[i:i + pattern_len]
                for j in range(i + pattern_len, len(data) - pattern_len, pattern_len):
                    if data[j:j + pattern_len] == pattern:
                        matches += 1
            
            pattern_score += matches / (len(data) / pattern_len)
        
        return pattern_score
    
    def extract_key_schedule(self) -> Dict[str, Any]:
        """
        Attempt to extract AES key schedule material.
        Key schedules have specific structural properties.
        """
        key_schedule = {
            'found': False,
            'candidates': []
        }
        
        # AES-128 expanded key is 176 bytes (11 round keys × 16 bytes)
        # AES-256 expanded key is 240 bytes (15 round keys × 16 bytes)
        
        for size in [176, 240]:
            for offset in range(0, self.size - size, 16):
                chunk = self.data[offset:offset + size]
                
                # Check if this might be a key schedule
                if self.looks_like_key_schedule(chunk, size):
                    key_schedule['found'] = True
                    key_schedule['candidates'].append({
                        'offset': hex(offset),
                        'size': size,
                        'type': 'AES-128' if size == 176 else 'AES-256'
                    })
        
        return key_schedule
    
    def looks_like_key_schedule(self, data: bytes, size: int) -> bool:
        """Check if data looks like an AES key schedule."""
        # Key schedules have moderate entropy (not too random, not too ordered)
        entropy = self.calculate_entropy(data)
        
        # Should have reasonable entropy but not maximum
        return 5.0 < entropy < 7.5
    
    def analyze(self) -> Dict[str, Any]:
        """Perform comprehensive analysis of the whitebox data."""
        print("[*] Starting whitebox data analysis...")
        print(f"[*] Data size: {self.size} bytes")
        
        results = {
            'file_size': self.size,
            'aes_tables': self.detect_aes_tables(),
            'xor_tables': self.detect_xor_tables(),
            'lookup_tables': self.detect_lookup_tables(),
            'key_schedule': self.extract_key_schedule(),
            'overall_entropy': self.calculate_entropy(self.data)
        }
        
        print(f"[+] Found {len(results['aes_tables'])} potential AES tables")
        print(f"[+] Found {len(results['xor_tables'])} potential XOR tables")
        print(f"[+] Found {len(results['lookup_tables'])} lookup tables")
        print(f"[+] Key schedule found: {results['key_schedule']['found']}")
        print(f"[+] Overall entropy: {results['overall_entropy']:.2f}")
        
        return results
    
    def extract_table_data(self, table_info: Dict[str, Any]) -> bytes:
        """Extract raw table data based on analysis results."""
        offset = int(table_info['offset'], 16)
        size = table_info['size']
        return self.data[offset:offset + size]


def main():
    parser = argparse.ArgumentParser(
        description='Extract and analyze whitebox cryptographic tables from binary data'
    )
    parser.add_argument('input', help='Input binary file (e.g., wb_data.bin)')
    parser.add_argument('-o', '--output', help='Output JSON file for analysis results')
    parser.add_argument('-e', '--extract', help='Extract specific table to file (by offset, e.g., 0x1000)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Read input file
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"[!] Error: Input file '{args.input}' not found")
        sys.exit(1)
    
    print(f"[*] Reading {args.input}...")
    data = input_path.read_bytes()
    
    # Create extractor and analyze
    extractor = WhiteboxExtractor(data)
    results = extractor.analyze()
    
    # Save results if output file specified
    if args.output:
        output_path = Path(args.output)
        print(f"[*] Saving analysis to {args.output}...")
        with output_path.open('w') as f:
            json.dump(results, f, indent=2)
        print("[+] Analysis saved successfully")
    
    # Extract specific table if requested
    if args.extract:
        print(f"[*] Extracting table at offset {args.extract}...")
        # Find the table in results
        for table_list in [results['aes_tables'], results['xor_tables'], results['lookup_tables']]:
            for table in table_list:
                if table['offset'] == args.extract:
                    table_data = extractor.extract_table_data(table)
                    output_name = f"table_{args.extract}.bin"
                    Path(output_name).write_bytes(table_data)
                    print(f"[+] Table extracted to {output_name}")
                    break
    
    print("\n[+] Analysis complete!")
    
    if args.verbose:
        print("\n=== Detailed Results ===")
        print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()

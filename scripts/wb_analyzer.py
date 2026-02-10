#!/usr/bin/env python3
"""
Whitebox Cryptography Analyzer
===============================
Advanced analysis tool for whitebox AES implementations.
Performs differential analysis, key recovery attempts, and table relationship mapping.

Usage:
    python3 wb_analyzer.py <extracted_tables.json> [options]

Example:
    python3 wb_analyzer.py wb_tables.json --attack differential
"""

import json
import struct
import sys
import argparse
from pathlib import Path
from typing import Dict, List, Tuple, Any, Optional
from collections import defaultdict


class WhiteboxAnalyzer:
    """Analyze whitebox implementations and attempt key recovery."""
    
    def __init__(self, tables_data: Dict[str, Any]):
        self.tables = tables_data
        self.aes_sbox = self._get_standard_sbox()
        self.analysis_results = {}
        
    def _get_standard_sbox(self) -> List[int]:
        """Return the standard AES S-box for comparison."""
        return [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
        ]
    
    def compare_with_standard_sbox(self, table_data: bytes) -> Dict[str, Any]:
        """Compare a table with the standard AES S-box."""
        if len(table_data) != 256:
            return {'error': 'Table size mismatch'}
        
        matches = 0
        differences = []
        
        for i in range(256):
            if table_data[i] == self.aes_sbox[i]:
                matches += 1
            else:
                differences.append({
                    'index': i,
                    'expected': self.aes_sbox[i],
                    'found': table_data[i]
                })
        
        return {
            'matches': matches,
            'match_percentage': (matches / 256) * 100,
            'differences': differences[:10]  # First 10 differences
        }
    
    def differential_analysis(self) -> Dict[str, Any]:
        """
        Perform differential cryptanalysis on the whitebox tables.
        Look for patterns that might reveal the embedded key.
        """
        results = {
            'method': 'differential_analysis',
            'findings': []
        }
        
        print("[*] Performing differential analysis...")
        
        # Analyze AES tables
        for table in self.tables.get('aes_tables', []):
            if table['type'] == 'AES_SBOX':
                finding = {
                    'table_offset': table['offset'],
                    'type': 'S-box variant',
                    'entropy': table['entropy'],
                    'unique_values': table['unique_bytes']
                }
                
                # Check if this is a standard S-box or a modified one
                if table['unique_bytes'] == 256:
                    finding['analysis'] = 'Likely XOR-masked S-box'
                    finding['recommendation'] = 'Try XOR differential analysis'
                else:
                    finding['analysis'] = 'Modified or partial S-box'
                    finding['recommendation'] = 'Manual inspection required'
                
                results['findings'].append(finding)
        
        print(f"[+] Found {len(results['findings'])} differential patterns")
        return results
    
    def table_relationship_analysis(self) -> Dict[str, Any]:
        """
        Analyze relationships between different tables.
        Whitebox implementations often use chained tables.
        """
        results = {
            'method': 'table_relationships',
            'chains': []
        }
        
        print("[*] Analyzing table relationships...")
        
        all_tables = []
        for key in ['aes_tables', 'xor_tables', 'lookup_tables']:
            all_tables.extend(self.tables.get(key, []))
        
        # Sort by offset
        all_tables.sort(key=lambda x: int(x['offset'], 16))
        
        # Look for adjacent or related tables
        for i in range(len(all_tables) - 1):
            t1 = all_tables[i]
            t2 = all_tables[i + 1]
            
            offset1 = int(t1['offset'], 16)
            offset2 = int(t2['offset'], 16)
            gap = offset2 - (offset1 + t1['size'])
            
            # If tables are close together, they might be related
            if 0 <= gap < 64:
                results['chains'].append({
                    'table1': t1['offset'],
                    'table2': t2['offset'],
                    'gap': gap,
                    'relationship': 'adjacent'
                })
        
        print(f"[+] Found {len(results['chains'])} table relationships")
        return results
    
    def key_recovery_attack(self) -> Dict[str, Any]:
        """
        Attempt key recovery using known whitebox attack techniques.
        This is a simplified version demonstrating the approach.
        """
        results = {
            'method': 'key_recovery',
            'status': 'partial',
            'key_candidates': []
        }
        
        print("[*] Attempting key recovery...")
        
        # Check if we have key schedule material
        if self.tables.get('key_schedule', {}).get('found'):
            candidates = self.tables['key_schedule']['candidates']
            print(f"[+] Found {len(candidates)} key schedule candidates")
            
            for candidate in candidates:
                results['key_candidates'].append({
                    'offset': candidate['offset'],
                    'type': candidate['type'],
                    'status': 'requires_extraction'
                })
        else:
            print("[-] No key schedule material detected")
            results['status'] = 'not_found'
        
        return results
    
    def entropy_distribution_analysis(self) -> Dict[str, Any]:
        """
        Analyze entropy distribution across tables.
        Can reveal obfuscation patterns.
        """
        results = {
            'method': 'entropy_distribution',
            'statistics': {}
        }
        
        print("[*] Analyzing entropy distribution...")
        
        entropies = []
        
        for table in self.tables.get('aes_tables', []):
            if 'entropy' in table:
                entropies.append(table['entropy'])
        
        for table in self.tables.get('xor_tables', []):
            if 'entropy' in table:
                entropies.append(table['entropy'])
        
        if entropies:
            results['statistics'] = {
                'min': min(entropies),
                'max': max(entropies),
                'avg': sum(entropies) / len(entropies),
                'count': len(entropies)
            }
            print(f"[+] Entropy range: {results['statistics']['min']:.2f} - {results['statistics']['max']:.2f}")
        else:
            print("[-] No entropy data available")
        
        return results
    
    def generate_attack_recommendations(self) -> List[str]:
        """Generate specific attack recommendations based on analysis."""
        recommendations = []
        
        # Check what tables we have
        has_sbox = len(self.tables.get('aes_tables', [])) > 0
        has_xor = len(self.tables.get('xor_tables', [])) > 0
        has_key_schedule = self.tables.get('key_schedule', {}).get('found', False)
        
        if has_sbox:
            recommendations.append(
                "1. Try differential power analysis (DPA) on S-box operations"
            )
            recommendations.append(
                "2. Attempt to unmask S-boxes using known plaintext attacks"
            )
        
        if has_xor:
            recommendations.append(
                "3. Analyze XOR table patterns for key material"
            )
        
        if has_key_schedule:
            recommendations.append(
                "4. Extract key schedule and derive master key using AES key expansion"
            )
        
        recommendations.append(
            "5. Use dynamic analysis with controlled inputs to map table usage"
        )
        
        return recommendations
    
    def analyze(self) -> Dict[str, Any]:
        """Perform comprehensive whitebox analysis."""
        print("\n" + "="*60)
        print("WHITEBOX CRYPTOGRAPHY ANALYSIS")
        print("="*60 + "\n")
        
        results = {
            'differential_analysis': self.differential_analysis(),
            'table_relationships': self.table_relationship_analysis(),
            'key_recovery': self.key_recovery_attack(),
            'entropy_distribution': self.entropy_distribution_analysis(),
            'recommendations': self.generate_attack_recommendations()
        }
        
        print("\n" + "="*60)
        print("ATTACK RECOMMENDATIONS")
        print("="*60)
        for rec in results['recommendations']:
            print(f"  {rec}")
        print()
        
        return results


def main():
    parser = argparse.ArgumentParser(
        description='Analyze whitebox cryptographic implementations'
    )
    parser.add_argument('input', help='Input JSON file from wb_data_extractor.py')
    parser.add_argument('-o', '--output', help='Output JSON file for analysis results')
    parser.add_argument('-a', '--attack', 
                       choices=['differential', 'key_recovery', 'all'],
                       default='all',
                       help='Type of analysis to perform')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    
    args = parser.parse_args()
    
    # Read input file
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"[!] Error: Input file '{args.input}' not found")
        print("[!] First run: python3 wb_data_extractor.py wb_data.bin -o wb_tables.json")
        sys.exit(1)
    
    print(f"[*] Loading tables from {args.input}...")
    with input_path.open('r') as f:
        tables_data = json.load(f)
    
    # Create analyzer
    analyzer = WhiteboxAnalyzer(tables_data)
    
    # Perform analysis
    results = analyzer.analyze()
    
    # Save results if output file specified
    if args.output:
        output_path = Path(args.output)
        print(f"\n[*] Saving analysis to {args.output}...")
        with output_path.open('w') as f:
            json.dump(results, f, indent=2)
        print("[+] Analysis saved successfully")
    
    if args.verbose:
        print("\n=== Detailed Results ===")
        print(json.dumps(results, indent=2))
    
    print("\n[+] Analysis complete!")


if __name__ == '__main__':
    main()

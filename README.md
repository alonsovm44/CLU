# CLU

*USE F1 TO OPEN CONSOLE*
do not touch output.json

CLU is a static analysis and visualization tool for Windows PE executables, 
designed to provide an immediate, structured understanding of a binary before 
deeper reverse engineering.

It focuses on *triage*, *structural comprehension*, and *human-centered visualization*, 
rather than automated verdicts.

---

## Overview

Analyzing unknown executables often requires opening heavy tools 
or relying on opaque automated results. CLU fills the gap between “having a file”
 and “starting deep reverse engineering”.

CLU combines a lightweight PE analysis backend with an interactive visual frontend that highlights:

- Binary structure
- Section layout and entropy
- Entry point location
- Import usage
- Early risk signals

The goal is not to decide whether a binary is malicious,
 but to help a human analyst understand *how it is built*.

---

## Key Features

### Static PE Analysis
- PE32 and PE32+ (x86 / x64) support
- Section parsing with size, permissions, and entropy
- Import table parsing (DLLs and functions)
- Entry point detection
- Timestamp extraction

### Visual Structural Representation
- Radial visualization of sections
- Central semantic core representing the binary
- Color-coded entropy and risk levels
- Entry point highlighted directly in the structure

### Human-Oriented Heuristics
- RWX section detection
- High-entropy section detection
- Entry point outside `.text` detection
- Global binary risk summary (low / medium / high)

### Interactive Exploration
- Hover tooltips for quick inspection
- Click-to-select sections with detailed side panel
- Import overview grouped by DLL
- Immediate global summary HUD

---

## Architecture

CLU is intentionally split into two components:

### Backend (C++)
- Standalone PE parser
- No external dependencies
- Outputs structured analysis as JSON

### Frontend (LÖVE / Lua)
- Real-time visualization
- Interactive UI
- Consumes backend JSON output
- Designed for clarity and exploration

This separation allows the analysis engine and the visualization layer to evolve independently.

---

## Typical Use Cases

- Malware triage and early inspection
- Reverse engineering preparation
- Educational exploration of PE internals
- Auditing compiled executables
- Visual comparison of binaries

CLU is not intended to replace disassemblers, sandboxes, or antivirus engines. It complements them.

---

## Example Workflow

1. Run CLU on a Windows executable
2. Review the global summary (risk, structure, imports)
3. Inspect section layout and entropy visually
4. Identify the entry point location
5. Decide whether deeper analysis is warranted

---

## Limitations

- Static analysis only (no dynamic execution)
- Heuristic-based signals, not definitive classification
- Windows PE format only
- No disassembly or control-flow analysis

---

## Project Status

CLU is currently an experimental but functional tool.

Core analysis and visualization features are implemented and stable, with ongoing work focused on improving heuristics, usability, and interpretability.

---

## Future Directions

Potential areas of expansion include:

- Import-level interaction and capability grouping
- Detection of common packers and loaders
- Binary comparison and diff visualization
- Exportable analysis reports
- Additional heuristic signals

---

## License

Alonso Velazquez Morfin.
All rights reserved (C) 2025

---

## Disclaimer

CLU does not determine whether a binary is malicious or safe.

It provides structured information and visual context to assist human analysis.

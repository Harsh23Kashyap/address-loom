# Address Loom

A file offset cannot explain every byte in a requested memory span. Address Loom opens authored PE-header fixtures and shows file-backed bytes, synthesized zero-fill, ambiguous declarations and missing data. It compares a start-only shortcut with a stronger whole-range control and a segmented provenance receipt.

This independent teaching diagnostic connects to reverse-engineering topics in COMPSCI 564, co-taught by Jeffrey Hamalainen, Seth Landsman, Nick Merlino, Edward Walters and Adam Woodbury. It is not an official assignment, instructor-authored research result, paper reproduction or endorsed tool.

## Findings

Across 24 authored fixtures and 900 requests, the start-only shortcut made 60 false file-byte claims out of 234 claims. The whole-range control made 174 correct claims and no false claims, but abstained on 105 of the 279 resolvable requests. The provenance receipts contain 1,125 segments and passed an independent check of 9,675 byte origins. Reversing section order changed 15 shortcut decisions. These are finite authored counterexamples, not real-binary failure prevalence or analyst learning results.

Open fixture 10, request 15: RVA 0x11FF, length 8. One file byte (value 52 hex, offset 0x3FF) is followed by seven zero-fill bytes without file offsets. The app makes both origins visible. Contiguous memory does not require contiguous file backing.

## Use and reproduce

Python 3.12 or later; standard library only:

```sh
python3 research/check_study.py
python3 research/check_controls.py
python3 build.py
python3 -m http.server 8000 --directory website
```

Open http://localhost:8000. Choose a saved fixture and request, inspect origins and decoded section headers, or calculate a bounded span in your browser. JSON exports include the full fixture bytes, all saved receipts for that fixture, selected request, browser calculation, source versions and hashes. Byte CSV and filtered request CSV exports follow the visible case or filter. The page verifies its fetched payload checksum before displaying evidence.

Replay without replacing saved outputs:

```sh
python3 research/run_study.py /tmp/address-loom-replay.json
```

Compare that file byte-for-byte with results/study.json. Existing targets are refused. Inputs, generator and protocol were sealed before evaluation. Eight known answers, six planted corruptions, three malformed-header rejections, 2,700 request transformations, reordered requests and byte-identical replay passed. The checker independently decodes header integers and expands byte ownership without importing the interval partitioner.

Optional Apple LLVM objdump inspection read all 24 authored fixtures without executing them. It verified section names and ImageBase + RVA only. Two assumptions about its Size column failed and are retained. No size semantics, loader acceptance or mapping correctness is claimed from that external tool. See results/header-probes/ and FINDINGS.md.

The model uses declared virtual section spans, without Windows loader page rounding or alignment enforcement. It excludes header mapping, certificate directories and relocations. Some fixtures are intentionally malformed. No Ghidra, Windows loader, real binary corpus, participant study or teaching-efficacy evaluation was run. See SOURCES.md, NOTICE.md, study/PROTOCOL.md, results/ and QA.md.

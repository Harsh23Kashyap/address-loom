# Address Loom findings

The start-only shortcut made 234 complete file-byte claims across 900 requests: 174 correct and 60 false under the frozen declared-span contract. The whole-range single-section control made 174 correct claims and no false claims, but abstained on 105 of the 279 resolved requests. These are finite-suite outcomes, not prevalence estimates for real tools or binaries.

Interval provenance returned 1,125 segments. An independently written ownership checker verified every origin and value across 9,675 requested bytes. There are 279 requests resolved entirely to file data or zero-fill, 621 containing unresolved bytes, and 225 with multiple origin kinds. Mixed origins can include unresolved combinations; neither mixed nor unresolved implies malware.

Default example: fixture 10, request 15, RVA 0x11FF, length 8. The receipt is one file byte at offset 0x3FF (value 52 hex), then seven synthesized zeros without file offsets. The shortcut reads a contiguous file range beginning at 0x3FF, crossing into data that does not back those virtual bytes. The control abstains. Another useful span, RVA 0x1FFE with length 4, contains two zeros followed by two file bytes from .beta at offset 0x400.

False shortcut claims occur in raw-padding (9 requests), adjacent sections (21), virtual overlap (21), and virtual holes (9). Matched sizes, zero-tail, shared-raw and truncated-file families have zero false claims: physical file bounds already force abstention in many of those cases. These negative controls remain visible.

Validation passed eight known answers, six planted corruptions, three malformed-header rejections, all 900 requests under each of section reversal, raw translation and virtual translation, request reordering and byte-identical replay. Provenance and the whole-range control were invariant; 15 shortcut decisions changed when sections were reversed. All saved scientific values passed the independent checker without implementation corrections.

External inspection used /usr/bin/objdump (Apple LLVM 21) on all 24 frozen byte fixtures, with return code zero and no stderr. No fixture was executed. Only section names and ImageBase + RVA were verified. Two comparator assumptions about Size failed: VirtualSize in case 4, then SizeOfRawData in case 7. Both failures are retained. That tool is not the mapping oracle; the independent byte checker supplies mapping evidence.

The teaching connection is the official Spring 2027 COMPSCI 564 course, co-taught by Jeffrey Hamalainen and four colleagues. No attributable paper was identified, and there was no private assignment access, endorsement, paper reproduction or teaching-efficacy study. The diagnostic is independently authored.

The contract uses half-open declared VirtualSize ownership, distinguishing raw size from physical file bounds. It excludes header mapping, certificate directories, relocations, page padding, alignment enforcement and Windows loader quirks. Some headers intentionally contain malformed declarations. A production parser comparison, Windows execution, real-corpus study and analyst learning evaluation were not run.

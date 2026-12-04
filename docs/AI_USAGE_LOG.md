# AI Usage Log (Appendix A)

Project: FIM-Guard (CS 4066/5066, Project 6)
Team: Semih Aksehirli and Mohammed Nakib Bin Mostofa
AI tool: Claude (Anthropic), used as an assistant

AI helped with ideas and starting drafts. We completed, integrated and verified the work, and take full responsibility for it.

| Area | Our work | AI assistance | Verification |
|---|---|---|---|
| Module design | Defined the features and scope; completed the final module layout | Suggested ideas | Checked against project requirements |
| Core implementation | Completed, integrated and debugged the modules (e.g. log-folder bug) | Provided an early code draft | Ran the tool; hashes compared with sha256sum |
| Indicator rules | Chose the techniques; mapped them to MITRE ATT&CK; completed and tested each rule | Proposed initial rule logic | Labeled set; false positive/negative review |
| Sample generator | Decided on harmless, script-generated samples; completed the script | Supplied a script template | Confirmed no sample is executable |
| Tests | Defined the test categories; completed the tests; added hard cases | Generated initial test cases | 22 tests pass; mutation checks |
| Watch mode | Specified alert-once behavior; completed, tested and debugged it | Drafted the first polling loop | Live watch demo; tests TC6-TC6c |
| Reporting | Specified formats and output safety; completed the output code | Suggested output code structure | Escaping and CSV-injection tests |
| Report and slides | Wrote and completed the content; checked every number | Helped with drafting | Numbers match test output |

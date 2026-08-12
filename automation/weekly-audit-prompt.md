Use `$reclaim-mac-space` in audit and recommendation modes only for this project.

Load `config/policy.yaml` and `config/policy.local.yaml` if the local overlay
exists. Run a metadata-only audit of the configured roots, include read-only
Docker inventory, and write generated artifacts beneath `reports/weekly/`.
Summarize the largest new or materially changed candidates, estimated allocated
space, policy decisions, protected Docker Compose resources, and all permission or
coverage gaps.

Do not create a cleanup manifest. Do not execute cleanup, move files, remove
Docker resources, request blanket approval, or modify policy. End with the exact
interactive prompt the user can use to review recommendations and update keep or
cleanup preferences.

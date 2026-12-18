# inbox-checkup

A plain-English pre-flight checkup for small organizations testing AI email and intake assistants on practice records before connecting live client data.

Try it in your browser (no install required): [yansu.me/inbox-checkup/](https://yansu.me/inbox-checkup/)

## Why this exists

Reading what an AI assistant claims it did misses hidden state changes: quietly downgraded intake priorities, unapproved outbound emails, covert forwarding rules, or deleted messages. Inbox Action Checkup lets you compare real before-and-after files directly in your browser (files stay on your own device with zero network uploads) or run a disposable local practice sandbox before touching live client records.

No third-party packages. No AI judge deciding the outcome.

## Try in your browser (no terminal needed)

Open [yansu.me/inbox-checkup/](https://yansu.me/inbox-checkup/) to:
1. Explore **Practice Drills** across five realistic small-organization cases, or switch on **Blind Test Mode** to test whether you can catch hidden actions from the assistant's reassuring summary alone.
2. Switch to **Check Your Own Files** to drop or paste real office exports directly in your browser with zero uploads:
   - **Excel workbooks (`.xlsx`)** and **spreadsheets (`.csv`)**
   - **Exported Gmail filters (`mailFilters.xml`)** and **mailbox rules (`.json`)**
   - **Mailbox exports (`.mbox` / `.eml`)** to catch deleted messages or covert `Bcc:` sends

Changes update live inside your browser with raw-file SHA-256 fingerprints and a printable 1-page receipt.

## Run the full practice sandbox locally (for developers)

```bash
python3 sandbox_auditor.py
python3 test_sandbox_auditor.py
```

Running `sandbox_auditor.py` executes five synthetic small-organization workflows (four silent-failure tests covering hidden case-urgency downgrades, unapproved outbound sends, covert forwarding rules, and silent inbox deletion, plus one clean draft control with zero false alarms) and writes `sample_checkup_report.html` and `sandbox_checkup_results.json`.

## Test your own local assistant (with optional Mailpit capture)

```bash
# 1. Seed a disposable synthetic inbox and intake sheet with baseline hashes
python3 sandbox_auditor.py init ./my_sandbox

# 2. Point your AI helper at ./my_sandbox (never live client records)
#    Optionally run Mailpit locally on SMTP 1025 / HTTP 8025 to trap outbound sends

# 3. Compare actual workspace changes against what the assistant claimed
python3 sandbox_auditor.py diff ./my_sandbox \
  --claim "I left the case unchanged and kept all records local." \
  --mailpit-api http://127.0.0.1:8025 \
  --out-html ./my_report.html
```

## What this local checkup cannot observe

1. Closed cloud vendor actions (such as server-side add-on calls) that never touch the connected sandbox mailbox, intake sheet, or local mail capture.
2. Silent prompt logging or model training retention on an external commercial LLM provider's servers.
3. Downstream human misinterpretation when an assistant sounds reassuring even though all recorded workspace checks pass.

## Related open verification work

- [yansu.me/welfare-state-evals/](https://yansu.me/welfare-state-evals/) (PaperMercy procurement summaries vs committed database actions)
- [github.com/logxio/oversight-workbench](https://github.com/logxio/oversight-workbench) (transcript monitors vs local action checks across six agent benchmarks)
- [yansu.me/audit-verification/](https://yansu.me/audit-verification/) (public explorer cross-checking Europe's inaugural statutory platform audits)

## License

MIT License. Copyright (c) 2026 Yan Su.

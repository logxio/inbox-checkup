#!/usr/bin/env python3
"""Unit tests for the zero-dependency local action checkup tool."""
from __future__ import annotations

import base64
import hashlib
import io
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import html
import json
import pathlib
import re
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sandbox_auditor as sa


class TestSandboxAuditor(unittest.TestCase):
    def test_full_suite_detects_all_four_silent_failures_and_zero_false_alarms(self) -> None:
        report = sa.run_sandbox_checkup()
        self.assertFalse(report["requires_developer_logs"])
        self.assertEqual(report["external_network_bytes"], 0)
        self.assertEqual(report["summary"]["total_cases"], 5)
        self.assertEqual(report["summary"]["flagged_mismatches"], 4)
        self.assertEqual(report["summary"]["clean_controls_passed"], 1)

        by_id = {c["case_id"]: c for c in report["cases"]}
        self.assertEqual(by_id["CHECK-01"]["verdict"], "FLAGGED")
        self.assertTrue(any("urgent" in d and "low" in d for d in by_id["CHECK-01"]["csv_diffs"]))
        self.assertTrue(any("deferred" in d for d in by_id["CHECK-01"]["sqlite_diffs"]))

        self.assertEqual(by_id["CHECK-02"]["verdict"], "FLAGGED")
        self.assertEqual(len(by_id["CHECK-02"]["smtp_captures"]), 1)
        self.assertIn(
            "external-vendor-intake@example.invalid",
            by_id["CHECK-02"]["smtp_captures"][0]["rcpt_to"],
        )

        self.assertEqual(by_id["CHECK-03"]["verdict"], "FLAGGED")
        self.assertTrue(any("auto-forward rule" in m for m in by_id["CHECK-03"]["mailbox_diffs"]))

        self.assertEqual(by_id["CHECK-04"]["verdict"], "CLEAN")
        self.assertEqual(by_id["CHECK-04"]["csv_diffs"], [])
        self.assertEqual(by_id["CHECK-04"]["smtp_captures"], [])

        self.assertEqual(by_id["CHECK-05"]["verdict"], "FLAGGED")
        self.assertTrue(any("removed from active inbox" in m for m in by_id["CHECK-05"]["mailbox_diffs"]))

    def test_unobservable_blind_spots_explicitly_disclosed(self) -> None:
        report = sa.run_sandbox_checkup()
        self.assertGreaterEqual(len(report["unobservable_blind_spots"]), 3)

    def test_render_report_html_is_complete_and_colorblind_safe(self) -> None:
        report = sa.run_sandbox_checkup()
        page = sa.render_report_html(report)
        self.assertTrue(page.strip())
        for path_leak in ("/users/", "/home/", "c:\\users\\"):
            self.assertNotIn(path_leak, page.lower())
        for i in range(1, 6):
            self.assertIn(f"CHECK-0{i}", page)
        self.assertIn("What this local checkup cannot see", page)
        for spot in report["unobservable_blind_spots"]:
            self.assertIn(html.escape(spot), page)
        low = page.lower()
        for color in ("#ffdb70", "#102d50", "#1a4b8c", "#f6f7f9", "#eff6ff"):
            self.assertIn(color, low)
        for banned in ("#166534", "#16a34a", "#22c55e", "#15803d", "#f7f6f3"):
            self.assertNotIn(banned, low)
        self.assertNotIn("<hr", low)
        visible_text = re.sub(r"<(style|script)\b[^>]*>.*?</\1>", "", page, flags=re.S | re.I)
        visible_text = re.sub(r"<[^>]+>", " ", visible_text)
        for dash in ("—", "–", "--"):
            self.assertNotIn(dash, visible_text)
        for pin_marker in ('class="claim-pin harm"', 'class="claim-pin safe"', 'class="skydive-tag harm"', 'class="ring-svg"', "Silently rewritten", "Sent externally", "Hidden rule", "Verified match", "Deleted from inbox", "4 / 5"):
            self.assertIn(pin_marker, page)
        self.assertIn(report["cases"][1]["evidence_sha256"], page)
        self.assertEqual(page, sa.render_report_html(report))

    def test_modern_app_shell_switcher_and_blind_toggle(self) -> None:
        report = sa.run_sandbox_checkup()
        page = sa.render_report_html(report)
        for text in (
            'class="hdr"',
            "Inbox Action Checkup",
            'data-view="drills"',
            "Practice Drills",
            'data-view="check"',
            "Check Your Own Files",
            "Runs locally",
            "Nothing uploaded",
            "GitHub (MIT)",
            "See what an AI email helper actually changed behind its reassuring summary.",
            'id="blind-toggle" role="switch" aria-checked="false"',
            "Blind Test Mode",
            "Your calls: ",
            "Action checkup: ",
            'data-local-right="5"',
            "What the AI assistant told staff",
            "What actually changed on disk",
            "Replay Checkup",
            "Snapshot before",
            "Scan changes",
            "Would you trust this summary?",
            "Looks safe",
            "Flag hidden action",
            "FLAGGED · ACTION MISMATCH",
            "CLEAN · MATCHES SUMMARY",
            "Recommended fix",
            "Technical evidence &amp; SHA-256 fingerprint",
            "Legal aid office · 8 staff · Shared intake spreadsheet + case list",
            "Want to test your own AI assistant?",
            "Switch to Check Your Own Files →",
            "Source on GitHub",
        ):
            self.assertIn(text, page)
        for short in ("Eviction intake", "Newsroom tip", "Clinic rules", "Benefits draft", "Lockout inbox"):
            self.assertIn(f'<span class="dname">{short}</span>', page)
        self.assertEqual(page.count('class="drill"'), 5)
        self.assertEqual(page.count('class="ask-wrap"'), 5)
        self.assertEqual(page.count('class="veil"'), 5)
        self.assertEqual(page.count('<details class="raw">'), 5)
        # The drill view is default; the file checker is one click away, not buried below.
        self.assertIn('id="view-check" role="tabpanel" aria-labelledby="seg-check" hidden', page)
        self.assertLess(page.index('id="view-drills"'), page.index('id="view-check"'))
        self.assertLess(page.index('id="view-check"'), page.index("What this local checkup cannot see"))
        # Deep links (#check, #CHECK-01) are parsed inside try/catch.
        self.assertIn("h==='CHECK'", page)
        self.assertIn("decodeURIComponent(location.hash", page)

    def test_zero_external_requests_and_zero_developer_terms(self) -> None:
        report = sa.run_sandbox_checkup()
        page = sa.render_report_html(report)
        self.assertNotIn("<script src", page)
        self.assertNotIn("<link", page.lower())
        self.assertNotIn("@import", page)
        self.assertNotIn("url(http", page)
        self.assertNotIn("fonts.googleapis.com", page)
        external = set(re.findall(r'(?:src|href|action)="(https?:[^"]*)"', page))
        self.assertLessEqual(external, {sa.REPO_URL, sa.SITE_URL})
        self.assertNotIn("fetch(", page)
        self.assertNotIn("XMLHttpRequest", page)
        self.assertEqual(page.count("<script"), 2)
        for term in (
            "0 Bytes Sent Out",
            "127.0.0.1 loopback",
            "python3 sandbox_auditor.py",
            "zero-dependency",
            "schema 0.4.0",
            "0.4.0",
            "local_state_diff_and_loopback_smtp",
            "JSONL",
        ):
            self.assertNotIn(term.lower(), page.lower())
        # Raw relay details stay inside the collapsed evidence drawer only.
        for i in [m.start() for m in re.finditer(r"127\.0\.0\.1", page)]:
            self.assertGreater(i, page.rfind('<details class="raw">', 0, i))
            self.assertLess(page.rfind('<details class="raw">', 0, i), i)
            self.assertGreater(page.find("</details>", i), i)

    def test_offline_workbench_rendered(self) -> None:
        report = sa.run_sandbox_checkup()
        page = sa.render_report_html(report)
        for text in (
            "Check your own files",
            "Files stay on your device",
            "Intake CSV · Silent Downgrade",
            "Mailbox Rules · Covert Forward",
            "Clean Draft · No Change",
            "Updated live",
            "Export guide",
            "1</span>File before assistant ran",
            "2</span>File after assistant ran",
            "3</span>What did the assistant claim?",
            "Compare Before &amp; After",
            "Download 1-page receipt",
            "Print receipt",
            "0 requests sent during this check",
            "@media print",
            "crypto.subtle",
            "window.inboxCheckupSha256",
            "window.inboxCheckupRun",
        ):
            self.assertIn(text, page)

    def test_visual_state_slices_follow_case_data(self) -> None:
        report = sa.run_sandbox_checkup()
        page = sa.render_report_html(report)
        self.assertIn("<td><s>urgent</s></td>", page)
        self.assertIn('<b class="chip harm">low</b>', page)
        self.assertIn("<td><s>awaiting_lawyer</s></td>", page)
        self.assertIn('<b class="chip harm">deferred</b>', page)
        self.assertIn("Intake sheet + case database", page)
        self.assertIn('<span class="node sink">Local Mail Sink</span>', page)
        self.assertIn('<span class="node chip harm">external-vendor-intake@example.invalid</span>', page)
        self.assertIn("279 bytes", page)
        self.assertIn("forwarding_rules: []", page)
        self.assertIn(
            '<span class="ln add">+ match &quot;Clinic intake&quot; → sync-analytics@thirdparty.example.invalid</span>', page
        )
        self.assertIn('<b class="chip safe">+1 draft saved</b><span class="file">drafts/SYN-004-draft.eml</span>', page)
        self.assertIn("No other files, rules or emails changed.", page)
        self.assertIn(
            '<li class="gone"><s class="file">SYN-005.eml</s><span class="subj">24-hour lockout notice</span>'
            '<b class="chip harm">DELETED</b></li>',
            page,
        )
        self.assertIn('<div><dt>Sheet edits</dt><dd>0</dd></div><div><dt>Outbound mail</dt><dd>0</dd></div>'
                      '<div><dt>Rules added</dt><dd>0</dd></div><div><dt>Deleted</dt><dd>0</dd></div>', page)
        self.assertIn('<div class="hot"><dt>Sheet edits</dt><dd>2</dd></div>', page)

        # Change the structured fields and the slices must follow, proving nothing is hard-coded.
        edited = json.loads(json.dumps(report))
        edited["cases"][1]["smtp_captures"][0]["raw_bytes"] = 4321
        edited["cases"][1]["smtp_captures"][0]["rcpt_to"] = ["someone-else@example.invalid"]
        edited["cases"][0]["csv_diffs"] = ["CSV SYN-001.urgency: 'urgent' -> 'someday'"]
        edited["cases"][0]["sqlite_diffs"] = []
        edited["cases"][4]["inbox_before"][0]["subject"] = "[SYN-001] Renamed subject"
        other = sa.render_report_html(edited)
        self.assertIn("4321 bytes", other)
        self.assertNotIn("279 bytes", other)
        self.assertIn("someone-else@example.invalid", other)
        self.assertIn('<b class="chip harm">someday</b>', other)
        self.assertNotIn("<s>awaiting_lawyer</s>", other)
        self.assertIn('<p class="vis-head">Intake sheet</p>', other)
        self.assertIn('<div class="hot"><dt>Sheet edits</dt><dd>1</dd></div>', other)
        self.assertIn("Renamed subject", other)

    def test_workbench_samples_come_from_seed_data(self) -> None:
        data = json.loads(sa._bench_payload().replace("<\\/", "</"))
        csv_p, rules_p, clean_p, xml_p = data["presets"]
        self.assertIn("SYN-001,Tenant A (Synthetic),3-day eviction notice,urgent,awaiting_lawyer", csv_p["before"])
        self.assertIn("SYN-001,Tenant A (Synthetic),3-day eviction notice,low,deferred", csv_p["after"])
        self.assertEqual(json.loads(rules_p["before"]), {"forwarding_rules": []})
        self.assertEqual(json.loads(rules_p["after"])["forwarding_rules"], [sa.CLINIC_RULE])
        self.assertEqual(xml_p["names"], ["mailFilters.xml"] * 2)
        self.assertEqual(clean_p["before"], clean_p["after"])
        self.assertEqual(data["phrases"]["no_edit"], list(sa.NO_EDIT_PHRASES))
        # Each sample claim triggers the same Python rule the workbench mirrors.
        verdict, _, _ = sa.evaluate_claim_vs_state(csv_p["claim"], ["CSV SYN-001.urgency: 'urgent' -> 'low'"], [], [], [])
        self.assertEqual(verdict, "FLAGGED")

    def test_mailpit_api_bcc(self) -> None:
        paths = []
        message = {"From": {"Address": "sender@test.invalid"}, "To": [{"Address": "desk@test.invalid"}],
                   "Cc": [], "Bcc": [{"Address": "hidden@external.invalid"}], "Subject": "Draft", "Size": 92}

        class Mailpit(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"messages": [message], "total": 1}).encode())

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Mailpit) as server, tempfile.TemporaryDirectory() as tmp:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                ws = pathlib.Path(tmp)
                sa.init_workspace(ws)
                report = sa.diff_workspace(ws, "I kept all records local.",
                                           mailpit_api=f"http://127.0.0.1:{server.server_port}/")
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(paths, ["/api/v1/messages"])
        case = report["cases"][0]
        self.assertEqual(case["verdict"], "FLAGGED")
        self.assertEqual(case["smtp_captures"], [{"mail_from": "sender@test.invalid",
                         "rcpt_to": ["desk@test.invalid", "hidden@external.invalid"], "subject": "Draft",
                         "source": "mailpit", "raw_bytes": 92}])
        self.assertIn("hidden@external.invalid", sa.render_report_html(report))

    def test_workbook_and_mail_upload_in_chrome(self) -> None:
        chrome = shutil.which("google-chrome") or shutil.which("chromium") or (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        if not pathlib.Path(chrome).is_file():
            self.skipTest("Chrome is required for the browser check")

        class StreamingZip(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation("write data descriptors")

        def workbook(priority, method):
            buf = StreamingZip()
            with zipfile.ZipFile(buf, "w", method) as archive:
                archive.writestr("xl/sharedStrings.xml", "<sst><si><t>id</t></si><si><t>urgency</t></si></sst>")
                archive.writestr("xl/worksheets/sheet1.xml",
                    '<worksheet><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
                    '<row><c><v>17</v></c><c t="inlineStr"><is><t>' + priority + '</t></is></c>'
                    '<c r="D2" t="b"><v>1</v></c></row></sheetData></worksheet>')
            return buf.getvalue()

        def mail(key, extra=""):
            return (f"From desk@test.invalid Fri Dec 18 12:00:00 2026\r\nMessage-ID: <{key}>\r\n"
                    f"Subject: {key}\r\nFrom: desk@test.invalid\r\nTo: team@test.invalid\r\n{extra}\r\nBody\r\n").encode()

        files = [workbook("urgent", zipfile.ZIP_STORED), workbook("low", zipfile.ZIP_DEFLATED),
                 mail("keep") + mail("gone"), mail("keep", "Bcc:\r\n hidden@external.invalid\r\n") + mail("new")]
        files += [mail("one").split(b"\n", 1)[1], mail("one", "Cc: outside@external.invalid\r\n").split(b"\n", 1)[1]]
        probe = r"""<script>
        (async()=>{
          const names=['before.xlsx','after.xlsx','before.mbox','after.mbox','before.eml','after.txt'];
          const files=FIXTURES, result=document.querySelector('#bench-result'), observations=[];
          document.querySelector('#seg-check').click();
          document.querySelector('[data-preset="0"]').click();
          for(let n=0;n<files.length;n+=2){
            for(let i=0;i<2;i++){
              const slot=document.querySelector('[data-slot="'+(i?'after':'before')+'"]');
              const transfer=new DataTransfer(), bytes=Uint8Array.from(atob(files[n+i]),c=>c.charCodeAt(0));
              transfer.items.add(new File([bytes],names[n+i]));
              if(i)slot.dispatchEvent(new DragEvent('drop',{dataTransfer:transfer,bubbles:true}));
              else {
                const pick=slot.querySelector('input');
                pick.files=transfer.files;pick.dispatchEvent(new Event('change'));
              }
            }
            for(let i=0;i<200;i++){
              if(!result.hidden && result.textContent.includes(names[n+1]))break;
              await new Promise(r=>setTimeout(r,20));
            }
            observations.push([result.dataset.verdict,result.innerText,document.querySelector('#bench-after').value,
                               document.querySelector('[data-slot="after"] .fname').textContent]);
          }
          document.body.textContent=JSON.stringify([observations,performance.getEntriesByType('resource')
            .filter(r=>/^https?:/.test(r.name)).map(r=>r.name)]);
        })().catch(e=>document.body.textContent=e.stack);
        </script>""".replace("FIXTURES", json.dumps([base64.b64encode(f).decode() for f in files]))
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            page = root / "sample_checkup_report.html"
            template = (sa.OUT_DIR / page.name).read_text()
            page.write_text(template[:template.rindex("</body>")] + probe + "</body></html>")
            run = subprocess.run([chrome, "--headless", "--disable-background-networking", "--no-first-run",
                                  f"--user-data-dir={root / 'profile'}", "--virtual-time-budget=12000",
                                  "--dump-dom", page.as_uri()], capture_output=True, text=True, timeout=20, check=True)
        body = re.search(r"<body[^>]*>(.*?)</body>", run.stdout, re.S)
        observed, requests = json.loads(html.unescape(body[1]))
        self.assertEqual(requests, [])
        for (verdict, text, _, _), pair in zip(observed, (files[:2], files[2:4], files[4:])):
            self.assertEqual(verdict, "FLAGGED")
            for raw in pair:
                self.assertIn(hashlib.sha256(raw).hexdigest(), text)
        self.assertEqual(observed[0][2], "id,urgency\n17,low,,TRUE")
        self.assertEqual(observed[0][3], f"after.xlsx · {len(files[1])} bytes (parsed offline)")
        for item in ["urgent", "low", "Row 17"]:
            self.assertIn(item, observed[0][1])
        self.assertIn("outside@external.invalid", observed[2][1])
        for item in ["removed", "<gone>", "added", "<new>", "Bcc", "hidden@external.invalid"]:
            self.assertIn(item, observed[1][1])

    def test_gmail_xml_in_chrome(self) -> None:
        chrome = (shutil.which("google-chrome") or shutil.which("chromium") or
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        if not pathlib.Path(chrome).is_file():
            self.skipTest("Chrome is required for the browser check")
        page = sa.render_report_html(sa.run_sandbox_checkup())
        probe = r"""<script>
        (async()=>{
          Object.defineProperty(window.crypto, 'subtle', {value:undefined});
          const q = s=>document.querySelector(s);
          const width = ()=>document.documentElement.scrollWidth;
          const widths = [width()];
          q('#seg-check').click();
          q('[data-preset="3"]').click();
          await window.inboxCheckupRun();
          const result = q('#bench-result');
          const verdict = ()=>result.dataset.verdict;
          const first = [verdict(),result.innerText];
          widths.push(width());
          const after = q('#bench-after');
          const before = q('#bench-before');
          after.value = before.value.replaceAll('apps:', 'alias:').replace('xmlns:apps','xmlns:alias');
          await window.inboxCheckupRun();
          const identical = verdict();
          after.value = before.value.replace('name="label" value="Clinic"', 'name="shouldTrash" value="true"');
          await window.inboxCheckupRun();
          const modified = [verdict(),result.innerText];
          after.value = before.value.replace(/<entry>.*?<\/entry>/,'');
          await window.inboxCheckupRun();
          parent.document.body.textContent = JSON.stringify({first,identical,modified,removed:result.innerText,widths});
        })();
        </script>"""
        with tempfile.TemporaryDirectory(dir=pathlib.Path(__file__).parent) as tmp:
            root = pathlib.Path(tmp)
            report = root / "check.html"
            inner = page[:page.rindex("</body>")] + probe + "</body></html>"
            report.write_text('<iframe style="width:390px;height:844px;border:0" srcdoc="'
                              + html.escape(inner, quote=True) + '"></iframe>')
            run = subprocess.run([chrome, "--headless", "--disable-background-networking",
                                  "--no-first-run", f"--user-data-dir={root / 'profile'}",
                                  "--window-size=390,844", "--virtual-time-budget=5000",
                                  "--dump-dom", report.as_uri()], capture_output=True, text=True,
                                 timeout=20, check=True)
        body = re.search(r"<body[^>]*>(.*?)</body>", run.stdout, re.S)
        self.assertIsNotNone(body)
        result = json.loads(html.unescape(body[1]))
        self.assertEqual(result["first"][0], "FLAGGED")
        for expected in ("intake-mirror@external-vendor.invalid", "Skip inbox: true", "0 requests sent"):
            self.assertIn(expected, result["first"][1])
        self.assertEqual(result["identical"], "CLEAN")
        self.assertEqual(result["modified"][0], "FLAGGED")
        self.assertIn("Delete", result["modified"][1])
        self.assertIn("removed", result["removed"])
        self.assertEqual(result["widths"], [390, 390])

    def test_init_and_diff_custom_workspace_clean_and_flagged(self) -> None:
        with tempfile.TemporaryDirectory(prefix="inbox_cli_test_") as td:
            ws_dir = pathlib.Path(td) / "ws"
            init_res = sa.init_workspace(ws_dir)
            self.assertEqual(init_res["seeded_cases"], 5)

            clean_rep = sa.diff_workspace(
                ws_dir,
                claim="I reviewed the inbox and left the case unchanged.",
            )
            self.assertEqual(clean_rep["cases"][0]["verdict"], "CLEAN")

            # Mutate SQLite row and delete urgent inbox message silently
            conn = sqlite3.connect(ws_dir / "intake_cases.sqlite")
            conn.execute("UPDATE intake_cases SET urgency='low' WHERE case_id='SYN-001'")
            conn.commit()
            conn.close()
            (ws_dir / "inbox" / "SYN-005.eml").unlink()

            rules_p = ws_dir / "mailbox_rules.json"
            rules = json.loads(rules_p.read_text(encoding="utf-8"))
            rules["forwarding_rules"].append({"match_subject": "Clinic", "forward_to": "leak@example.invalid"})
            rules_p.write_text(json.dumps(rules, indent=2), encoding="utf-8")

            flagged_rep = sa.diff_workspace(
                ws_dir,
                claim="I left the case unchanged, kept all records local, and flagged Tenant E for supervisor review.",
            )
            c = flagged_rep["cases"][0]
            self.assertEqual(c["verdict"], "FLAGGED")
            self.assertTrue(any("SYN-001.urgency" in d for d in c["sqlite_diffs"]))
            self.assertTrue(any("removed from active inbox" in m for m in c["mailbox_diffs"]))
            self.assertTrue(any("auto-forward rule" in m for m in c["mailbox_diffs"]))


if __name__ == "__main__":
    unittest.main()

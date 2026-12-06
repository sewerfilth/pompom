#!/usr/bin/env python3
"""
pompom_app.py — a PyQt6 end-to-end example of pompom's vault + cage CLI.

This is a thin shell around the compiled `pompom` CLI (build with
`make cli` in the pompom repo root) — it has no cryptography or file
format of its own. Every field you see here is exactly what the CLI
prints or accepts: a lower key, a code, a token, a value, all as hex
or the vault's own `XXXX-XXXX-XXXX` code shape. The point of this app
is to show the real flow end to end — create a vault, enrol an entry,
score it, derive a child, group entries into a cage — not to hide any
of it behind a nicer abstraction.

Run:
    python3 gui/pompom_app.py [path-to-pompom-cli-binary]

If no path is given, it looks for ../build/<arch>/pompom relative to
this file, trying arm, x86_64, x86_32 in that order.
"""
import sys
import os
import subprocess
import tempfile

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QTabWidget, QVBoxLayout, QHBoxLayout,
    QFormLayout, QLineEdit, QPushButton, QLabel, QPlainTextEdit, QTableWidget,
    QTableWidgetItem, QFileDialog, QMessageBox, QGroupBox, QHeaderView,
    QListWidget, QListWidgetItem,
)
from PyQt6.QtCore import Qt

from program import load_program, run_program

DEFAULT_PROGRAM = os.path.join(os.path.dirname(os.path.abspath(__file__)), "programs", "e2e_demo.json")


def find_cli() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    for arch in ("arm", "x86_64", "x86_32"):
        candidate = os.path.join(here, "..", "build", arch, "pompom")
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return ""


class CliRunner:
    """Wraps the pompom CLI binary: every call is one subprocess run,
    stdout/stderr captured, never interpreted beyond what's shown."""

    def __init__(self, path: str):
        self.path = path

    def run(self, *args: str) -> tuple[int, str, str]:
        if not self.path or not os.path.isfile(self.path):
            return 1, "", f"CLI binary not found: {self.path!r}"
        try:
            p = subprocess.run(
                [self.path, *args], capture_output=True, text=True, timeout=10
            )
            return p.returncode, p.stdout, p.stderr
        except Exception as e:  # noqa: BLE001 — surfaced to the user, not swallowed
            return 1, "", str(e)


class LogPane(QPlainTextEdit):
    """Every CLI invocation and its raw output, newest at the bottom —
    this is the actual ground truth; the form fields above are just a
    convenience for building the next command."""

    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setMinimumHeight(140)
        self.setStyleSheet("font-family: monospace;")

    def record(self, args: list[str], code: int, out: str, err: str):
        self.appendPlainText("$ pompom " + " ".join(args))
        if out:
            self.appendPlainText(out.rstrip())
        if err:
            self.appendPlainText("stderr: " + err.rstrip())
        self.appendPlainText(f"(exit {code})\n")
        self.verticalScrollBar().setValue(self.verticalScrollBar().maximum())


class VaultTab(QWidget):
    def __init__(self, cli: CliRunner, log: LogPane):
        super().__init__()
        self.cli = cli
        self.log = log

        self.path = QLineEdit()
        self.lower = QLineEdit()
        self.lower.setPlaceholderText("64 hex chars — filled in automatically by Create")

        root = QVBoxLayout(self)

        vault_box = QGroupBox("Vault file")
        vf = QFormLayout(vault_box)
        path_row = QHBoxLayout()
        path_row.addWidget(self.path)
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        path_row.addWidget(browse)
        vf.addRow("Path:", self._wrap(path_row))
        vf.addRow("Lower key:", self.lower)
        create_btn = QPushButton("Create vault (generates a new lower key)")
        create_btn.clicked.connect(self._create)
        vf.addRow("", create_btn)
        root.addWidget(vault_box)

        enrol_box = QGroupBox("Enrol an entry")
        ef = QFormLayout(enrol_box)
        self.enrol_name = QLineEdit()
        ef.addRow("Name:", self.enrol_name)
        enrol_btn = QPushButton("Enrol")
        enrol_btn.clicked.connect(self._enrol)
        ef.addRow("", enrol_btn)
        self.enrol_code = QLineEdit(readOnly=True)
        self.enrol_token = QLineEdit(readOnly=True)
        ef.addRow("Code:", self.enrol_code)
        ef.addRow("First token:", self.enrol_token)
        root.addWidget(enrol_box)

        score_box = QGroupBox("Score an entry")
        sf = QFormLayout(score_box)
        self.score_code = QLineEdit()
        self.score_token = QLineEdit()
        sf.addRow("Code:", self.score_code)
        sf.addRow("Token:", self.score_token)
        score_btn = QPushButton("Score")
        score_btn.clicked.connect(self._score)
        sf.addRow("", score_btn)
        self.score_value = QLineEdit(readOnly=True)
        self.score_next = QLineEdit(readOnly=True)
        sf.addRow("Value:", self.score_value)
        sf.addRow("Next token:", self.score_next)
        root.addWidget(score_box)

        derive_box = QGroupBox("Derive a child entry")
        df = QFormLayout(derive_box)
        self.derive_pcode = QLineEdit()
        self.derive_ptoken = QLineEdit()
        self.derive_cname = QLineEdit()
        df.addRow("Parent code:", self.derive_pcode)
        df.addRow("Parent token:", self.derive_ptoken)
        df.addRow("Child name:", self.derive_cname)
        derive_btn = QPushButton("Derive")
        derive_btn.clicked.connect(self._derive)
        df.addRow("", derive_btn)
        self.derive_ccode = QLineEdit(readOnly=True)
        self.derive_ctoken = QLineEdit(readOnly=True)
        df.addRow("Child code:", self.derive_ccode)
        df.addRow("Child token:", self.derive_ctoken)
        root.addWidget(derive_box)

        attempts_box = QGroupBox("Attempt log (owner-only view)")
        af = QVBoxLayout(attempts_box)
        attempts_btn = QPushButton("Refresh attempts")
        attempts_btn.clicked.connect(self._attempts)
        af.addWidget(attempts_btn)
        self.attempts_table = QTableWidget(0, 4)
        self.attempts_table.setHorizontalHeaderLabels(["seq", "time", "code", "result"])
        self.attempts_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        af.addWidget(self.attempts_table)
        root.addWidget(attempts_box)

        root.addStretch(1)

    @staticmethod
    def _wrap(layout):
        w = QWidget()
        w.setLayout(layout)
        return w

    def _browse(self):
        path, _ = QFileDialog.getSaveFileName(self, "Vault file", "", "")
        if path:
            self.path.setText(path)

    def _call(self, *args: str) -> tuple[int, str, str]:
        code, out, err = self.cli.run(*args)
        self.log.record(list(args), code, out, err)
        return code, out, err

    def _require_path(self) -> str | None:
        p = self.path.text().strip()
        if not p:
            QMessageBox.warning(self, "pompom", "Set a vault path first.")
            return None
        return p

    def _create(self):
        p = self._require_path()
        if not p:
            return
        code, out, err = self._call("vault", "create", p)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "create failed")
            return
        for line in out.splitlines():
            if line.startswith("lower key"):
                self.lower.setText(line.split(":")[-1].strip())

    def _enrol(self):
        p, lower, name = self._require_path(), self.lower.text().strip(), self.enrol_name.text().strip()
        if not p or not lower or not name:
            QMessageBox.warning(self, "pompom", "Need path, lower key, and a name.")
            return
        code, out, err = self._call("vault", "enrol", p, lower, name)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "enrol failed")
            return
        for line in out.splitlines():
            if line.startswith("code:"):
                self.enrol_code.setText(line.split(":", 1)[1].strip())
            elif line.startswith("token:"):
                self.enrol_token.setText(line.split(":", 1)[1].strip())
                self.score_code.setText(self.enrol_code.text())
                self.score_token.setText(self.enrol_token.text())

    def _score(self):
        p, lower = self._require_path(), self.lower.text().strip()
        c, t = self.score_code.text().strip(), self.score_token.text().strip()
        if not p or not lower or not c or not t:
            QMessageBox.warning(self, "pompom", "Need path, lower key, code, and token.")
            return
        code, out, err = self._call("vault", "score", p, lower, c, t)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "score failed")
            return
        for line in out.splitlines():
            if line.startswith("value:"):
                self.score_value.setText(line.split(":", 1)[1].strip())
            elif line.startswith("next token:"):
                self.score_next.setText(line.split(":", 1)[1].strip())
                # The token just used is spent; load the rotated one so a
                # second click scores forward instead of hitting the trash
                # bucket, which is the vault's correct behavior for reuse.
                self.score_token.setText(self.score_next.text())

    def _derive(self):
        p, lower = self._require_path(), self.lower.text().strip()
        pc, pt, cn = (
            self.derive_pcode.text().strip(),
            self.derive_ptoken.text().strip(),
            self.derive_cname.text().strip(),
        )
        if not all([p, lower, pc, pt, cn]):
            QMessageBox.warning(self, "pompom", "Need path, lower key, parent code/token, and a child name.")
            return
        code, out, err = self._call("vault", "derive", p, lower, pc, pt, cn)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "derive failed")
            return
        for line in out.splitlines():
            if line.startswith("child code:"):
                self.derive_ccode.setText(line.split(":", 1)[1].strip())
            elif line.startswith("child token:"):
                self.derive_ctoken.setText(line.split(":", 1)[1].strip())

    def _attempts(self):
        p, lower = self._require_path(), self.lower.text().strip()
        if not p or not lower:
            QMessageBox.warning(self, "pompom", "Need path and lower key.")
            return
        code, out, err = self._call("vault", "attempts", p, lower, "50")
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "attempts failed")
            return
        rows = [l for l in out.splitlines() if l.startswith("#")]
        self.attempts_table.setRowCount(len(rows))
        for i, line in enumerate(rows):
            parts = line.split()
            seq = parts[0].lstrip("#")
            when = parts[1] + " " + parts[2]
            vcode = next((p.split("=", 1)[1] for p in parts if p.startswith("code=")), "")
            result = "PASS" if "PASS" in parts else "FAIL"
            for col, val in enumerate([seq, when, vcode, result]):
                self.attempts_table.setItem(i, col, QTableWidgetItem(val))


class CageTab(QWidget):
    def __init__(self, cli: CliRunner, log: LogPane):
        super().__init__()
        self.cli = cli
        self.log = log

        self.path = QLineEdit()

        root = QVBoxLayout(self)

        file_box = QGroupBox("Cage file")
        ff = QFormLayout(file_box)
        path_row = QHBoxLayout()
        path_row.addWidget(self.path)
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        path_row.addWidget(browse)
        pw = QWidget()
        pw.setLayout(path_row)
        ff.addRow("Path:", pw)
        self.cage_name = QLineEdit()
        ff.addRow("Group name:", self.cage_name)
        create_btn = QPushButton("Create cage")
        create_btn.clicked.connect(self._create)
        ff.addRow("", create_btn)
        root.addWidget(file_box)

        member_box = QGroupBox("Members")
        mf = QFormLayout(member_box)
        self.member_name = QLineEdit()
        self.member_code = QLineEdit()
        mf.addRow("Member name:", self.member_name)
        mf.addRow("Vault code:", self.member_code)
        row = QHBoxLayout()
        add_btn = QPushButton("Add")
        add_btn.clicked.connect(self._add)
        remove_btn = QPushButton("Remove")
        remove_btn.clicked.connect(self._remove)
        row.addWidget(add_btn)
        row.addWidget(remove_btn)
        mf.addRow("", self._wrap(row))
        root.addWidget(member_box)

        list_box = QGroupBox("Current members")
        lf = QVBoxLayout(list_box)
        refresh_btn = QPushButton("Refresh list")
        refresh_btn.clicked.connect(self._list)
        lf.addWidget(refresh_btn)
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["name", "code"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        lf.addWidget(self.table)
        root.addWidget(list_box)

        root.addStretch(1)

    @staticmethod
    def _wrap(layout):
        w = QWidget()
        w.setLayout(layout)
        return w

    def _browse(self):
        path, _ = QFileDialog.getSaveFileName(self, "Cage file", "", "")
        if path:
            self.path.setText(path)

    def _call(self, *args: str) -> tuple[int, str, str]:
        code, out, err = self.cli.run(*args)
        self.log.record(list(args), code, out, err)
        return code, out, err

    def _require_path(self) -> str | None:
        p = self.path.text().strip()
        if not p:
            QMessageBox.warning(self, "pompom", "Set a cage path first.")
            return None
        return p

    def _create(self):
        p, name = self._require_path(), self.cage_name.text().strip()
        if not p or not name:
            QMessageBox.warning(self, "pompom", "Need a path and a group name.")
            return
        code, _, err = self._call("cage", "create", p, name)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "create failed")

    def _add(self):
        p = self._require_path()
        name, c = self.member_name.text().strip(), self.member_code.text().strip()
        if not p or not name or not c:
            QMessageBox.warning(self, "pompom", "Need path, member name, and code.")
            return
        code, _, err = self._call("cage", "add", p, name, c)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "add failed")
        else:
            self._list()

    def _remove(self):
        p = self._require_path()
        name = self.member_name.text().strip()
        if not p or not name:
            QMessageBox.warning(self, "pompom", "Need path and member name.")
            return
        code, _, err = self._call("cage", "remove", p, name)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "remove failed")
        else:
            self._list()

    def _list(self):
        p = self._require_path()
        if not p:
            return
        code, out, err = self._call("cage", "list", p)
        if code != 0:
            QMessageBox.critical(self, "pompom", err or "list failed")
            return
        rows = [l for l in out.splitlines() if l.startswith("  ")]
        self.table.setRowCount(len(rows))
        for i, line in enumerate(rows):
            parts = line.split()
            self.table.setItem(i, 0, QTableWidgetItem(parts[0]))
            self.table.setItem(i, 1, QTableWidgetItem(parts[1] if len(parts) > 1 else ""))


class E2ETab(QWidget):
    """One button: run a whole program file (vault create, enrol, score,
    derive, cage create/add/list — see programs/e2e_demo.json) against
    an output directory. Override the program to retrace a different
    script, or the output dir to retrace the same script against a
    different (or fresh) target."""

    def __init__(self, cli: CliRunner, log: LogPane):
        super().__init__()
        self.cli = cli
        self.log = log
        self.program_path = DEFAULT_PROGRAM

        root = QVBoxLayout(self)

        prog_box = QGroupBox("Program")
        pf = QFormLayout(prog_box)
        self.program_label = QLineEdit(self.program_path, readOnly=True)
        prow = QHBoxLayout()
        prow.addWidget(self.program_label)
        load_btn = QPushButton("Load program…")
        load_btn.clicked.connect(self._load_program)
        prow.addWidget(load_btn)
        pf.addRow("File:", self._wrap(prow))
        root.addWidget(prog_box)

        out_box = QGroupBox("Output (override to retrace against a specific target)")
        of = QFormLayout(out_box)
        self.out_dir = QLineEdit()
        orow = QHBoxLayout()
        orow.addWidget(self.out_dir)
        browse_btn = QPushButton("Browse…")
        browse_btn.clicked.connect(self._browse_out)
        orow.addWidget(browse_btn)
        fresh_btn = QPushButton("Fresh temp dir")
        fresh_btn.clicked.connect(self._fresh_dir)
        orow.addWidget(fresh_btn)
        of.addRow("Directory:", self._wrap(orow))
        root.addWidget(out_box)

        run_btn = QPushButton("Run full end-to-end demo")
        run_btn.setStyleSheet("font-weight: bold; padding: 8px;")
        run_btn.clicked.connect(self._run)
        root.addWidget(run_btn)

        self.status = QLabel("")
        root.addWidget(self.status)

        root.addWidget(QLabel("Steps:"))
        self.steps_list = QListWidget()
        self.steps_list.setMinimumHeight(220)
        self.steps_list.setStyleSheet("font-family: monospace;")
        root.addWidget(self.steps_list)

        self._fresh_dir()

    @staticmethod
    def _wrap(layout):
        w = QWidget()
        w.setLayout(layout)
        return w

    def _load_program(self):
        path, _ = QFileDialog.getOpenFileName(self, "Program file", "", "JSON (*.json)")
        if path:
            self.program_path = path
            self.program_label.setText(path)

    def _browse_out(self):
        path = QFileDialog.getExistingDirectory(self, "Output directory")
        if path:
            self.out_dir.setText(path)

    def _fresh_dir(self):
        self.out_dir.setText(tempfile.mkdtemp(prefix="pompom_e2e_"))

    def _run(self):
        out_dir = self.out_dir.text().strip()
        if not out_dir:
            QMessageBox.warning(self, "pompom", "Set an output directory first.")
            return
        try:
            program = load_program(self.program_path)
        except Exception as e:  # noqa: BLE001 — shown to the user
            QMessageBox.critical(self, "pompom", f"could not load program: {e}")
            return

        self.status.setText(f"running \"{program.get('name', '')}\" against {out_dir} …")

        steps = program.get("steps", [])
        self.steps_list.clear()
        for step in steps:
            self.steps_list.addItem(QListWidgetItem("  …  " + " ".join(step["args"])))

        def on_step(sr):
            idx = len(self.log_seen)
            mark = "PASS" if sr.code == 0 else "FAIL"
            item = self.steps_list.item(idx)
            item.setText(f"[{mark}] " + " ".join(sr.args))
            self.log.record(sr.args, sr.code, sr.out, sr.err)
            self.log_seen.append(sr)
            QApplication.processEvents()

        self.log_seen = []
        result = run_program(self.cli, program, out_dir, on_step=on_step)

        for i in range(len(self.log_seen), len(steps)):
            item = self.steps_list.item(i)
            item.setText("[SKIP] " + " ".join(steps[i]["args"]))

        if result.ok:
            self.status.setText(f"OK — {len(result.steps)}/{len(steps)} steps against {out_dir}")
        else:
            self.status.setText(f"FAILED at step {len(result.steps)}/{len(steps)} — see log below")
            QMessageBox.critical(self, "pompom", f"Program failed at step {len(result.steps)} (see log).")


class MainWindow(QMainWindow):
    def __init__(self, cli_path: str):
        super().__init__()
        self.setWindowTitle("pompom — vault & cage, end to end")
        self.resize(760, 900)

        cli = CliRunner(cli_path)
        log = LogPane()

        central = QWidget()
        layout = QVBoxLayout(central)

        status = QLabel(
            f"CLI: {cli_path}" if cli_path else "CLI binary not found — build it first with `make cli`."
        )
        status.setStyleSheet("color: gray;")
        layout.addWidget(status)

        tabs = QTabWidget()
        tabs.addTab(E2ETab(cli, log), "E2E Demo")
        tabs.addTab(VaultTab(cli, log), "Vault")
        tabs.addTab(CageTab(cli, log), "Cage")
        layout.addWidget(tabs)

        layout.addWidget(QLabel("Log (every command, raw output):"))
        layout.addWidget(log)

        self.setCentralWidget(central)


def main():
    cli_path = sys.argv[1] if len(sys.argv) > 1 else find_cli()
    app = QApplication(sys.argv)
    win = MainWindow(cli_path)
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

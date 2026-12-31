"""Entry point for Packet Pulse — Real-Time Network Packet Analyzer."""

from __future__ import annotations

import sys

from PyQt6.QtWidgets import QApplication, QMessageBox

from config import APP_NAME, APP_ORGANIZATION


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(APP_ORGANIZATION)

    try:
        from gui.main_window import PacketPulseWindow
    except ImportError as exc:
        QMessageBox.critical(
            None,
            "Missing Dependency",
            f"Packet Pulse could not start due to a missing dependency:\n\n{exc}\n\n"
            "Install required packages using:\n  pip install -r requirements.txt",
        )
        return 1

    window = PacketPulseWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

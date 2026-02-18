from __future__ import annotations

import json
import threading
import time
from datetime import datetime
from typing import TYPE_CHECKING

from flask import Flask, render_template
from flask_socketio import SocketIO

if TYPE_CHECKING:
    from netmonitor.core.sniffer import PacketSniffer
    from netmonitor.core.classifier import ProtocolClassifier
    from netmonitor.core.anomaly import AnomalyDetector

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static",
)
app.config["SECRET_KEY"] = "netmonitor-secret"
socketio = SocketIO(app, async_mode="eventlet", cors_allowed_origins="*")

_sniffer: "PacketSniffer | None" = None
_classifier: "ProtocolClassifier | None" = None
_detector: "AnomalyDetector | None" = None


@app.route("/")
def index():
    return render_template("dashboard.html")


def _emitter():
    while True:
        try:
            if _sniffer is None:
                time.sleep(1)
                continue

            stats = _sniffer.get_stats()
            packets = _sniffer.get_recent(30)
            alerts = _detector.get_alerts(20) if _detector else []
            proto_dist = _classifier.get_distribution() if _classifier else {}
            sev_counts = _detector.alert_count_by_severity() if _detector else {}

            packet_rows = []
            for p in reversed(packets):
                packet_rows.append({
                    "time": datetime.fromtimestamp(p.timestamp).strftime("%H:%M:%S"),
                    "src": f"{p.src_ip}:{p.src_port}" if p.src_port else p.src_ip,
                    "dst": f"{p.dst_ip}:{p.dst_port}" if p.dst_port else p.dst_ip,
                    "proto": p.protocol,
                    "length": p.length,
                    "info": p.info[:60],
                })

            alert_rows = []
            for a in reversed(alerts):
                alert_rows.append({
                    "time": datetime.fromtimestamp(a.timestamp).strftime("%H:%M:%S"),
                    "severity": a.severity,
                    "category": a.category,
                    "source": a.source_ip,
                    "message": a.message,
                })

            socketio.emit("update", {
                "stats": stats,
                "packets": packet_rows,
                "alerts": alert_rows,
                "protocols": proto_dist,
                "severity_counts": sev_counts,
            })

        except Exception:
            pass

        socketio.sleep(1)


def run_web_dashboard(
    sniffer: "PacketSniffer",
    classifier: "ProtocolClassifier",
    detector: "AnomalyDetector",
    host: str = "0.0.0.0",
    port: int = 5000,
) -> None:
    global _sniffer, _classifier, _detector
    _sniffer = sniffer
    _classifier = classifier
    _detector = detector

    socketio.start_background_task(_emitter)

    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║   NETMONITOR Web Dashboard                   ║")
    print(f"  ║   Open http://127.0.0.1:{port} in browser     ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")

    socketio.run(app, host=host, port=port, debug=False, use_reloader=False)

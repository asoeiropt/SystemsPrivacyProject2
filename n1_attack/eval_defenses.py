import json
import socket
import subprocess
import sys
import time
import numpy as np
import matplotlib.pyplot as plt
from client import send_message

PY = sys.executable


def wait_port(port, timeout=4.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def get_mix_status(port):
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
        s.sendall(b'{"type":"status"}\n')
        return json.loads(s.recv(4096).decode().strip())


def run_attack_trial(mode, mix_dummies=3, hb_timeout=0.8, hb_interval=0.25, ports=(19000, 19001, 18080)):
    p_mix, p_proxy, p_atk = ports
    procs = []
    try:
        m_proc = subprocess.Popen(
            [PY, "mix_server.py", "--port", str(p_mix), "--threshold", "5", "--mode", mode,
             "--mix-dummies", str(mix_dummies), "--hb-timeout", str(hb_timeout)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        procs.append(m_proc)
        wait_port(p_mix)

        a_proc = subprocess.Popen(
            [PY, "attack_server.py", "--victim", "alice", "--threshold", "5",
             "--mix-port", str(p_mix), "--port", str(p_atk)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        procs.append(a_proc)
        wait_port(p_atk)

        x_proc = subprocess.Popen(
            [PY, "proxy.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
             "--attack-url", f"http://127.0.0.1:{p_atk}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        procs.append(x_proc)
        wait_port(p_proxy)

        if mode in ("heartbeat", "both"):
            hb_proc = subprocess.Popen(
                [PY, "heartbeat.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
                 "--interval", str(hb_interval)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            procs.append(hb_proc)
            time.sleep(0.35)

        t_attack_start = time.monotonic()
        send_message("127.0.0.1", p_proxy, "bob", "carol", "hello")
        send_message("127.0.0.1", p_proxy, "carol", "dave", "world")

        det_ms = None
        if mode in ("heartbeat", "both"):
            deadline = time.monotonic() + hb_timeout + 0.6
            while time.monotonic() < deadline:
                if get_mix_status(p_mix)["attack_detected"]:
                    det_ms = (time.monotonic() - t_attack_start) * 1000.0
                    break
                time.sleep(0.02)

        t0 = time.monotonic()
        send_message("127.0.0.1", p_proxy, "alice", "bob", "my secret")
        latency_ms = (time.monotonic() - t0) * 1000.0
        time.sleep(0.3)

        st = get_mix_status(p_mix)
        if st["batches_fired"] == 0:
            attribution_prob = 0.0
        else:
            unknown_in_batch = 1 + (mix_dummies if mode in ("dummies", "both") else 0)
            attribution_prob = 1.0 / unknown_in_batch

        extra_msgs = st["mix_dummies_sent"] + st["hbs_received"]
        return {
            "attribution_prob": attribution_prob,
            "detection_ms": det_ms,
            "latency_ms": latency_ms,
            "extra_msgs": extra_msgs,
        }
    finally:
        for pr in procs:
            pr.terminate()
            try:
                pr.wait(timeout=1.0)
            except Exception:
                pr.kill()


def measure_false_alarms(hb_timeout=0.8, hb_interval=0.25, jitters=(0.0, 0.2, 0.5, 0.9, 1.3)):
    rates = []
    for jit in jitters:
        p_mix, p_proxy = 19100, 19101
        m_proc = subprocess.Popen(
            [PY, "mix_server.py", "--port", str(p_mix), "--threshold", "5",
             "--mode", "heartbeat", "--hb-timeout", str(hb_timeout)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        wait_port(p_mix)
        x_proc = subprocess.Popen(
            [PY, "proxy.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
             "--attack-url", "http://127.0.0.1:19999"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        wait_port(p_proxy)
        hb_proc = subprocess.Popen(
            [PY, "heartbeat.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
             "--interval", str(hb_interval), "--jitter", str(jit)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(2.2)
        st = get_mix_status(p_mix)
        rates.append(100.0 if st["attack_detected"] else 0.0)
        for pr in (hb_proc, x_proc, m_proc):
            pr.terminate()
            pr.wait(timeout=1.0)
    return list(jitters), rates


def main():
    configs = [
        ("Undefended (Lab 8)", "undefended", 0),
        ("Mix Dummies (K=2)",  "dummies",    2),
        ("Mix Dummies (K=4)",  "dummies",    4),
        ("Heartbeat Loop",     "heartbeat",  0),
        ("Combined (K=3+HB)",  "both",       3),
    ]

    summary = {}
    for label, mode, k in configs:
        trials = [run_attack_trial(mode, mix_dummies=k) for _ in range(3)]
        mean_attr = float(np.mean([t["attribution_prob"] * 100 for t in trials]))
        mean_lat = float(np.mean([t["latency_ms"] for t in trials]))
        mean_ov = float(np.mean([t["extra_msgs"] for t in trials]))
        dets = [t["detection_ms"] for t in trials if t["detection_ms"] is not None]
        mean_det = float(np.mean(dets)) if dets else None
        summary[label] = {
            "attacker_confidence_pct": mean_attr,
            "latency_ms": mean_lat,
            "extra_msgs": mean_ov,
            "detection_ms": mean_det,
        }
        det_str = f"{mean_det:.0f} ms" if mean_det is not None else "N/A"
        print(f"{label:22s} | Attacker Attribution={mean_attr:5.1f}% | Extra Msgs={mean_ov:4.1f} | Latency={mean_lat:5.1f} ms | Detection={det_str}")

    jitters, fa_rates = measure_false_alarms()
    print("\nHeartbeat False Alarm Rate vs Network Jitter (timeout=800ms):")
    for j, fa in zip(jitters, fa_rates):
        print(f"  Max Jitter={int(j*1000):4d} ms -> False Alarm={fa:5.1f}%")

    with open("part3_results.json", "w") as f:
        json.dump({"defenses": summary, "jitter_ms": [int(j * 1000) for j in jitters], "false_alarms": fa_rates}, f, indent=2)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.2))
    labels = list(summary.keys())
    confs = [summary[l]["attacker_confidence_pct"] for l in labels]
    bars = ax1.bar(labels, confs, color=["#d95f02", "#7570b3", "#7570b3", "#1b9e77", "#1b9e77"])
    ax1.set_ylabel("Attacker Attribution Confidence (%)")
    ax1.set_title("N-1 Attack Success Across Defenses")
    ax1.set_ylim(0, 115)
    ax1.tick_params(axis="x", rotation=20)
    for b, v in zip(bars, confs):
        ax1.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.1f}%", ha="center", fontsize=8.5)

    ax2.plot([int(j * 1000) for j in jitters], fa_rates, marker="o", linewidth=2, color="#e7298a")
    ax2.axvline(800, color="gray", linestyle="--", label="HB Timeout (800 ms)")
    ax2.set_xlabel("Network Delay Jitter (ms)")
    ax2.set_ylabel("False Alarm Rate (%)")
    ax2.set_title("Heartbeat False Alarms under Slow Network")
    ax2.set_ylim(-5, 110)
    ax2.grid(True, alpha=0.3)
    ax2.legend()

    plt.tight_layout()
    plt.savefig("part3_defense_results.png", dpi=200)
    print("\n[OK] Resultados guardados em part3_results.json e part3_defense_results.png")


if __name__ == "__main__":
    main()

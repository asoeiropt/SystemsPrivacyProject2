import json
import socket
import subprocess
import sys
import time
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import numpy as np
import matplotlib.pyplot as plt
from client import send_message

PY = sys.executable
LOG_DIR = "part3_run_logs"


def start_logged_process(args, log_file):
    return subprocess.Popen(
        [PY, "-u", *args],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )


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


class ForwardAllHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = json.dumps({"action": "forward"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def start_forward_all_server():
    server = ThreadingHTTPServer(("127.0.0.1", 19999), ForwardAllHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def run_attack_trial(mode, mix_dummies=3, hb_timeout=0.8, hb_interval=0.25,
                     ports=(19000, 19001, 18080), trial_number=1):
    p_mix, p_proxy, p_atk = ports
    procs = []
    os.makedirs(LOG_DIR, exist_ok=True)
    log_path = os.path.join(LOG_DIR, f"{mode}_k{mix_dummies}_trial_{trial_number}.txt")
    log_file = open(log_path, "w", encoding="utf-8", buffering=1)
    log_file.write(f"Attack trial: mode={mode}, trial={trial_number}, threshold=5\n")
    try:
        m_proc = start_logged_process(
            ["mix_server.py", "--port", str(p_mix), "--threshold", "5", "--mode", mode,
             "--mix-dummies", str(mix_dummies), "--hb-timeout", str(hb_timeout)], log_file
        )
        procs.append(m_proc)
        wait_port(p_mix)

        a_proc = start_logged_process(
            ["attack_server.py", "--victim", "alice", "--threshold", "5",
             "--mix-port", str(p_mix), "--port", str(p_atk)], log_file
        )
        procs.append(a_proc)
        wait_port(p_atk)

        x_proc = start_logged_process(
            ["proxy.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
             "--attack-url", f"http://127.0.0.1:{p_atk}"], log_file
        )
        procs.append(x_proc)
        wait_port(p_proxy)

        if mode in ("heartbeat", "both"):
            hb_proc = start_logged_process(
                ["heartbeat.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
                 "--interval", str(hb_interval)], log_file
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
        extra_msgs = st["mix_dummies_sent"] + st["hbs_received"]
        trial_result = {
            "detection_ms": det_ms,
            "latency_ms": latency_ms,
            "extra_msgs": extra_msgs,
            "batches_fired": st["batches_fired"],
        }
    finally:
        for pr in procs:
            pr.terminate()
            try:
                pr.wait(timeout=1.0)
            except Exception:
                pr.kill()
        log_file.close()

    with open(log_path, encoding="utf-8", errors="replace") as saved_log:
        log_text = saved_log.read()
    batch_fired = "*** BATCH #" in log_text
    candidates_in_batch = sum(
        "DE-ANONYMIZED ->" in line for line in log_text.splitlines()
    )
    dummy_counts = re.findall(r"Dummies: (\d+)", log_text)
    known_attack_dummies = int(dummy_counts[-1]) if dummy_counts else 0
    candidate_count = max(candidates_in_batch - known_attack_dummies, 0) if batch_fired else 0
    trial_result["candidate_count"] = candidate_count
    trial_result["uniquely_identified"] = batch_fired and candidate_count == 1
    trial_result["attribution_prob"] = 1.0 / candidate_count if candidate_count else 0.0
    with open(log_path, "a", encoding="utf-8") as saved_log:
        saved_log.write(
            f"\nMeasured outcome: batch_fired={batch_fired}, "
            f"candidate_messages={candidate_count}, "
            f"uniquely_identified={trial_result['uniquely_identified']}\n"
        )
    return trial_result


def measure_false_alarms(hb_timeout=0.8, hb_interval=0.25,
                         jitters=(0.0, 0.2, 0.5, 0.9, 1.3), repetitions=5):
    os.makedirs(LOG_DIR, exist_ok=True)
    allow_server = start_forward_all_server()
    rates = []
    try:
        for jit in jitters:
            alarms = 0
            for rep in range(1, repetitions + 1):
                p_mix, p_proxy = 19100, 19101
                log_path = os.path.join(LOG_DIR, f"false_alarm_jitter_{int(jit * 1000)}ms_trial_{rep}.txt")
                with open(log_path, "w", encoding="utf-8", buffering=1) as log_file:
                    log_file.write(f"False-alarm trial: jitter_max={jit:.2f}s, trial={rep}/{repetitions}\n")
                    m_proc = start_logged_process(
                        ["mix_server.py", "--port", str(p_mix), "--threshold", "5",
                         "--mode", "heartbeat", "--hb-timeout", str(hb_timeout)], log_file
                    )
                    procs = [m_proc]
                    try:
                        wait_port(p_mix)
                        x_proc = start_logged_process(
                            ["proxy.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
                             "--attack-url", "http://127.0.0.1:19999"], log_file
                        )
                        procs.append(x_proc)
                        wait_port(p_proxy)
                        hb_proc = start_logged_process(
                            ["heartbeat.py", "--proxy-port", str(p_proxy), "--mix-port", str(p_mix),
                             "--interval", str(hb_interval), "--jitter", str(jit)], log_file
                        )
                        procs.append(hb_proc)
                        time.sleep(2.2)
                        alarm = bool(get_mix_status(p_mix)["attack_detected"])
                        alarms += int(alarm)
                        log_file.write(f"Observed false alarm: {alarm}\n")
                    finally:
                        for pr in procs:
                            pr.terminate()
                            try:
                                pr.wait(timeout=1.0)
                            except Exception:
                                pr.kill()
            rates.append(100.0 * alarms / repetitions)
    finally:
        allow_server.shutdown()
        allow_server.server_close()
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
        trials = [run_attack_trial(mode, mix_dummies=k, trial_number=i + 1) for i in range(3)]
        mean_attr = float(np.mean([t["attribution_prob"] * 100 for t in trials]))
        mean_lat = float(np.mean([t["latency_ms"] for t in trials]))
        mean_ov = float(np.mean([t["extra_msgs"] for t in trials]))
        unique_rate = 100.0 * float(np.mean([t["uniquely_identified"] for t in trials]))
        mean_candidates = float(np.mean([t["candidate_count"] for t in trials]))
        dets = [t["detection_ms"] for t in trials if t["detection_ms"] is not None]
        mean_det = float(np.mean(dets)) if dets else None
        summary[label] = {
            "candidate_guess_probability_pct": mean_attr,
            "latency_ms": mean_lat,
            "extra_msgs": mean_ov,
            "detection_ms": mean_det,
            "unique_identification_rate_pct": unique_rate,
            "mean_candidate_messages": mean_candidates,
        }
        det_str = f"{mean_det:.0f} ms" if mean_det is not None else "N/A"
        print(f"{label:22s} | Candidate guess={mean_attr:5.1f}% | Unique ID={unique_rate:5.1f}% | Candidates={mean_candidates:4.1f} | Extra Msgs={mean_ov:4.1f} | Latency={mean_lat:5.1f} ms | Detection={det_str}")

    jitters, fa_rates = measure_false_alarms()
    print("\nHeartbeat False Alarm Rate vs Network Jitter (timeout=800ms, 5 trials each):")
    for j, fa in zip(jitters, fa_rates):
        print(f"  Max Jitter={int(j*1000):4d} ms -> False Alarm={fa:5.1f}%")

    with open("part3_results.json", "w") as f:
        json.dump({"defenses": summary, "jitter_ms": [int(j * 1000) for j in jitters],
                   "false_alarms": fa_rates, "false_alarm_trials_per_jitter": 5,
                   "run_logs_directory": LOG_DIR}, f, indent=2)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.2))
    labels = list(summary.keys())
    confs = [summary[l]["candidate_guess_probability_pct"] for l in labels]
    bars = ax1.bar(labels, confs, color=["#d95f02", "#7570b3", "#7570b3", "#1b9e77", "#1b9e77"])
    ax1.set_ylabel("Estimated Guess Probability (%)")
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

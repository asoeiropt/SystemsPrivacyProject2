import glob
import json
import os
import numpy as np
import matplotlib.pyplot as plt
from scapy.all import PcapReader, wrpcap, IP, TCP

N_CLIENTS = 6
START_TS = 1495.0
RNG = np.random.default_rng(42)


def load_client_packets(pcap_path):
    pkts = []
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            t = float(pkt.time)
            if t < START_TS:
                continue
            if IP in pkt and pkt[IP].src != "127.0.0.1" and pkt[IP].dst != "127.0.0.1":
                pkts.append(pkt)
    pkts.sort(key=lambda p: float(p.time))
    return pkts


def load_exit_timestamps_by_port(exit_pcaps, ports):
    flows = {p: [] for p in ports}
    for pcap_path in exit_pcaps:
        with PcapReader(pcap_path) as reader:
            for pkt in reader:
                t = float(pkt.time)
                if t < START_TS or TCP not in pkt:
                    continue
                sp, dp = pkt[TCP].sport, pkt[TCP].dport
                if sp in flows:
                    flows[sp].append(t)
                elif dp in flows:
                    flows[dp].append(t)
    return {p: np.array(sorted(v)) for p, v in flows.items()}


def save_sample_pcap(real_pkts, padded_ts, out_path):
    real_ts = np.array([float(p.time) for p in real_pkts])
    tpl = real_pkts[0]
    # Identifica os timestamps adicionados (dummies)
    all_pkts = list(real_pkts)
    idx_real = 0
    for t in padded_ts:
        if idx_real < len(real_ts) and abs(t - real_ts[idx_real]) < 1e-9:
            idx_real += 1
        else:
            d = tpl.copy()
            d.time = float(t)
            all_pkts.append(d)
    all_pkts.sort(key=lambda p: float(p.time))
    wrpcap(out_path, all_pkts)


# --- Estratégia 1: Random Padding (Processo de Poisson) ---
def pad_random_poisson(ts_real, rate_hz):
    t0, t1 = ts_real[0], ts_real[-1]
    if rate_hz <= 0 or t1 <= t0:
        return ts_real.copy(), 0.0

    n_expected = int((t1 - t0) * rate_hz * 1.3) + 10
    inter_arrivals = RNG.exponential(1.0 / rate_hz, size=n_expected)
    dummy_ts = t0 + np.cumsum(inter_arrivals)
    dummy_ts = dummy_ts[dummy_ts <= t1]

    padded = np.sort(np.concatenate([ts_real, dummy_ts]))
    overhead = (len(dummy_ts) / len(ts_real)) * 100.0
    return padded, overhead


# --- Estratégia 2: Constant-Rate Padding (Slots fixos) ---
def pad_constant_rate(ts_real, slot_sec):
    t0, t1 = ts_real[0], ts_real[-1]
    if slot_sec <= 0 or t1 <= t0:
        return ts_real.copy(), 0.0

    n_slots = int(np.ceil((t1 - t0) / slot_sec))
    counts, edges = np.histogram(ts_real, bins=n_slots, range=(t0, t0 + n_slots * slot_sec))
    empty_idx = np.where(counts == 0)[0]
    dummy_ts = edges[empty_idx] + 0.5 * slot_sec

    padded = np.sort(np.concatenate([ts_real, dummy_ts]))
    overhead = (len(dummy_ts) / len(ts_real)) * 100.0
    return padded, overhead


# --- Estratégia 3: Adaptive Padding (WTF-PAD / Shmatikov & Wang 2006) ---
def pad_adaptive_wtf(ts_real, burst_rate_hz):
    if burst_rate_hz <= 0 or len(ts_real) < 5:
        return ts_real.copy(), 0.0

    ipats = np.diff(ts_real)
    nonzero_ipats = ipats[(ipats > 1e-5) & (ipats < 0.5)]
    base_ipat = max(float(np.median(nonzero_ipats)) if len(nonzero_ipats) > 0 else 0.01, 0.004)
    gap_threshold = max(base_ipat * 6.0, 0.08)
    step_base = max(1.0 / burst_rate_hz, 0.002)

    dummy_ts = []
    for i in range(len(ts_real) - 1):
        gap = ts_real[i + 1] - ts_real[i]
        if gap > gap_threshold:
            # Preenche lacunas entre rajadas com rajadas falsas (state machine WTF-PAD)
            cur = ts_real[i] + step_base * RNG.uniform(0.5, 1.5)
            while cur < ts_real[i + 1] - 1e-4:
                dummy_ts.append(cur)
                cur += step_base * RNG.exponential(1.0) + 0.0005

    dummy_arr = np.array(dummy_ts, dtype=float)
    padded = np.sort(np.concatenate([ts_real, dummy_arr]))
    overhead = (len(dummy_arr) / len(ts_real)) * 100.0
    return padded, overhead


# --- As 3 Funções de Correlação da Parte 1 ---
def _fast_pearson(x, y):
    xc = x - x.mean()
    yc = y - y.mean()
    denom = np.sqrt(np.dot(xc, xc) * np.dot(yc, yc))
    return float(np.dot(xc, yc) / denom) if denom > 0 else 0.0


def score_pearson_ipat(ts_c, ts_e):
    ic, ie = np.diff(ts_c), np.diff(ts_e)
    n = min(len(ic), len(ie))
    if n < 5:
        return 0.0
    return _fast_pearson(ic[:n], ie[:n])


def score_xcorr_ipat(ts_c, ts_e, max_lag=150):
    ic, ie = np.diff(ts_c), np.diff(ts_e)
    n = min(len(ic), len(ie))
    if n < 10:
        return 0.0
    bc, be = ic[:n], ie[:n]
    best = 0.0
    for lag in range(-max_lag, max_lag + 1):
        if lag == 0:
            sc, se = bc, be
        elif lag > 0:
            sc, se = bc[lag:], be[:-lag]
        else:
            sc, se = bc[:lag], be[-lag:]
        if len(sc) > 5:
            r = _fast_pearson(sc, se)
            if r > best:
                best = r
    return best


def score_timebin_cosine(ts_c, ts_e, bin_size=0.25, max_lag_bins=12):
    if len(ts_c) == 0 or len(ts_e) == 0:
        return 0.0
    t0 = min(ts_c[0], ts_e[0])
    t1 = max(ts_c[-1], ts_e[-1])
    n_bins = int(np.ceil((t1 - t0) / bin_size)) + 1
    if n_bins < 5:
        return 0.0

    hc = np.log1p(np.histogram(ts_c, bins=n_bins, range=(t0, t0 + n_bins * bin_size))[0])
    he = np.log1p(np.histogram(ts_e, bins=n_bins, range=(t0, t0 + n_bins * bin_size))[0])

    best = 0.0
    for lag in range(-max_lag_bins, max_lag_bins + 1):
        if lag == 0:
            vc, ve = hc, he
        elif lag > 0:
            vc, ve = hc[lag:], he[:-lag]
        else:
            vc, ve = hc[:lag], he[-lag:]
        denom = np.linalg.norm(vc) * np.linalg.norm(ve)
        if denom > 0:
            sim = float(np.dot(vc, ve) / denom)
            if sim > best:
                best = sim
    return best


def eval_scores(mat):
    n = mat.shape[0]
    top1 = sum(int(np.argmax(mat[i]) == i) for i in range(n)) / n
    pos = np.diag(mat)
    neg = mat[~np.eye(n, dtype=bool)]
    ths = np.linspace(0.0, 1.0, 201)
    tprs = np.array([np.mean(pos >= th) for th in ths])
    fprs = np.array([np.mean(neg >= th) for th in ths])
    order = np.argsort(fprs)
    auc = float(np.trapezoid(tprs[order], fprs[order]))
    return top1, auc, float(np.mean(pos))


def main():
    os.makedirs("padded_pcaps", exist_ok=True)
    ports = [8000 + i for i in range(1, N_CLIENTS + 1)]

    raw_pkts = {}
    raw_ts = {}
    for i in range(1, N_CLIENTS + 1):
        pcaps = glob.glob(f"shadow.data/hosts/torclient{i}/*.pcap")
        raw_pkts[i] = load_client_packets(pcaps[0])
        raw_ts[i] = np.array([float(p.time) for p in raw_pkts[i]])

    exit_pcaps = glob.glob("shadow.data/hosts/exit*/*.pcap")
    exit_ts = load_exit_timestamps_by_port(exit_pcaps, ports)

    strategies = {
        "Random (Poisson)":   (pad_random_poisson, [0.0, 10.0, 30.0, 80.0, 180.0, 350.0]),
        "Constant-Rate":      (pad_constant_rate,  [0.0, 0.10, 0.04, 0.015, 0.006, 0.003]),
        "Adaptive (WTF-PAD)": (pad_adaptive_wtf,   [0.0, 10.0, 30.0, 80.0, 180.0, 350.0]),
    }

    metrics = {
        "Pearson R": score_pearson_ipat,
        "Cross-Corr": score_xcorr_ipat,
        "Time-Bin Cosine": score_timebin_cosine,
    }

    all_results = {}

    for strat_name, (pad_fn, params) in strategies.items():
        print(f"\n================ {strat_name} ================")
        strat_records = []

        for idx, param in enumerate(params):
            padded_ts = {}
            overheads = []
            for i in range(1, N_CLIENTS + 1):
                ts_p, ov = pad_fn(raw_ts[i], param)
                assert np.all(np.diff(ts_p) >= 0), "Erro: IPAT negativo detetado!"
                padded_ts[i] = ts_p
                overheads.append(ov)

                if idx == 3 and i == 1:
                    slug = strat_name.split()[0].lower()
                    save_sample_pcap(raw_pkts[1], ts_p, f"padded_pcaps/torclient1_{slug}.pcap")

            mean_ov = float(np.mean(overheads))
            rec = {"param": param, "overhead_pct": mean_ov, "scores": {}}

            line_parts = [f"Overhead={mean_ov:6.1f}%"]
            for m_name, m_fn in metrics.items():
                mat = np.zeros((N_CLIENTS, N_CLIENTS))
                for i in range(N_CLIENTS):
                    for j in range(N_CLIENTS):
                        mat[i, j] = m_fn(padded_ts[i + 1], exit_ts[ports[j]])
                top1, auc, pos_mean = eval_scores(mat)
                rec["scores"][m_name] = {"top1": top1, "auc": auc, "pos_mean": pos_mean}
                line_parts.append(f"{m_name}: Top1={top1*100:5.1f}% AUC={auc:.3f}")

            print(" | ".join(line_parts))
            strat_records.append(rec)

        all_results[strat_name] = strat_records

    with open("part2_results.json", "w") as f:
        json.dump(all_results, f, indent=2)

    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.2), sharey=True)
    colors = {"Pearson R": "#d95f02", "Cross-Corr": "#7570b3", "Time-Bin Cosine": "#1b9e77"}

    for ax, (strat_name, records) in zip(axes, all_results.items()):
        ovs = [r["overhead_pct"] for r in records]
        for m_name in metrics:
            aucs = [r["scores"][m_name]["auc"] for r in records]
            ax.plot(ovs, aucs, marker="o", linewidth=2, color=colors[m_name], label=m_name)
        ax.axhline(0.5, color="gray", linestyle="--", linewidth=1, alpha=0.6)
        ax.set_title(strat_name)
        ax.set_xlabel("Chaff Overhead (% extra packets)")
        ax.set_ylim(0.0, 1.05)
        ax.grid(True, alpha=0.3)

    axes[0].set_ylabel("Attack Effectiveness (ROC-AUC)")
    axes[2].legend(loc="lower left")
    plt.tight_layout()
    plt.savefig("part2_padding_overhead.png", dpi=200)
    print("\n[OK] Resultados guardados em part2_results.json e part2_padding_overhead.png")


if __name__ == "__main__":
    main()
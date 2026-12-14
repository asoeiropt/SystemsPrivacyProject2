import glob
import os
import numpy as np
import matplotlib.pyplot as plt
from scapy.all import PcapReader, IP, TCP
from scipy.stats import pearsonr

N_CLIENTS = 6
START_TS = 1495.0  # ignora bootstrap Tor antes do tgen arrancar


def load_client_timestamps(pcap_path):
    ts = []
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            t = float(pkt.time)
            if t < START_TS:
                continue
            if IP in pkt and pkt[IP].src != "127.0.0.1" and pkt[IP].dst != "127.0.0.1":
                ts.append(t)
    return np.array(sorted(ts))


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


def ts_to_ipats(ts):
    if len(ts) < 3:
        return np.array([0.0, 0.0, 0.0])
    return np.diff(ts)


# 1. Baseline: Pearson's R direto sobre IPATs (lag 0)
def score_pearson_ipat(ts_c, ts_e):
    ic, ie = ts_to_ipats(ts_c), ts_to_ipats(ts_e)
    n = min(len(ic), len(ie))
    if n < 3 or np.std(ic[:n]) == 0 or np.std(ie[:n]) == 0:
        return 0.0
    r, _ = pearsonr(ic[:n], ie[:n])
    return float(np.nan_to_num(r, nan=0.0))


# 2. Lab 7: Cross-Correlation com Pearson's R sobre IPATs
def score_xcorr_ipat(ts_c, ts_e, max_lag=150):
    ic, ie = ts_to_ipats(ts_c), ts_to_ipats(ts_e)
    n = min(len(ic), len(ie))
    if n < 10:
        return 0.0
    bc, be = ic[:n], ie[:n]
    best_r = -1.0
    for lag in range(-max_lag, max_lag + 1):
        if lag == 0:
            sc, se = bc, be
        elif lag > 0:
            sc, se = bc[lag:], be[:-lag]
        else:
            sc, se = bc[:lag], be[-lag:]
        if len(sc) > 5 and np.std(sc) > 0 and np.std(se) > 0:
            r, _ = pearsonr(sc, se)
            if not np.isnan(r) and r > best_r:
                best_r = r
    return float(max(best_r, 0.0))


# 3. Nova Função (Part 1): Log-Compressed Time-Binned Cosine Cross-Correlation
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

    best_sim = 0.0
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
            if sim > best_sim:
                best_sim = sim
    return best_sim


def evaluate_matrix(mat):
    n = mat.shape[0]
    top1 = sum(int(np.argmax(mat[i]) == i) for i in range(n)) / n
    pos = np.diag(mat)
    neg = mat[~np.eye(n, dtype=bool)]

    thresholds = np.linspace(0.0, 1.0, 201)
    tprs = [np.mean(pos >= th) for th in thresholds]
    fprs = [np.mean(neg >= th) for th in thresholds]
    # AUC via regra dos trapézios (ordenado por FPR crescente)
    order = np.argsort(fprs)
    auc = float(np.trapezoid(np.array(tprs)[order], np.array(fprs)[order]))
    return {
        "top1": top1,
        "pos_mean": float(np.mean(pos)),
        "neg_mean": float(np.mean(neg)),
        "auc": auc,
        "thresholds": thresholds,
        "tprs": np.array(tprs),
        "fprs": np.array(fprs),
    }


def main():
    ports = [8000 + i for i in range(1, N_CLIENTS + 1)]
    client_ts = {}
    for i in range(1, N_CLIENTS + 1):
        pcaps = glob.glob(f"shadow.data/hosts/torclient{i}/*.pcap")
        if not pcaps:
            raise FileNotFoundError(f"PCAP não encontrado para torclient{i}. Corre o Shadow primeiro.")
        client_ts[i] = load_client_timestamps(pcaps[0])
        print(f"[Client {i}] {len(client_ts[i])} pacotes capturados")

    exit_pcaps = glob.glob("shadow.data/hosts/exit*/*.pcap")
    exit_ts = load_exit_timestamps_by_port(exit_pcaps, ports)
    for i, p in enumerate(ports, 1):
        print(f"[Exit port {p} -> Client {i}] {len(exit_ts[p])} pacotes capturados")

    methods = {
        "Pearson R (IPAT, lag=0)": score_pearson_ipat,
        "Cross-Corr (IPAT, lag±150)": score_xcorr_ipat,
        "Time-Bin Cosine (Δt=0.25s)": score_timebin_cosine,
    }

    results = {}
    for name, fn in methods.items():
        mat = np.zeros((N_CLIENTS, N_CLIENTS))
        for i in range(N_CLIENTS):
            for j in range(N_CLIENTS):
                mat[i, j] = fn(client_ts[i + 1], exit_ts[ports[j]])
        res = evaluate_matrix(mat)
        results[name] = (mat, res)

        print(f"\n=== {name} ===")
        print(f"Top-1 Accuracy : {res['top1']*100:.1f}% ({int(round(res['top1']*N_CLIENTS))}/{N_CLIENTS})")
        print(f"Matching Mean  : {res['pos_mean']:.4f} | Non-Matching Mean: {res['neg_mean']:.4f}")
        print(f"ROC-AUC        : {res['auc']:.4f}")
        print("Score Matrix (rows=clients, cols=exits):")
        print(np.round(mat, 3))

    # Plot ROC (TPR vs FPR)
    plt.figure(figsize=(6.5, 4.5))
    for name, (_, res) in results.items():
        plt.plot(res["fprs"], res["tprs"], linewidth=2, label=f"{name} (AUC={res['auc']:.3f})")
    plt.plot([0, 1], [0, 1], "k--", alpha=0.4, label="Random Guess")
    plt.xlabel("False Positive Rate (FPR)")
    plt.ylabel("True Positive Rate (TPR)")
    plt.title(f"Traffic Correlation ROC ({N_CLIENTS} Concurrent Tor Clients)")
    plt.legend(loc="lower right")
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig("part1_roc_comparison.png", dpi=200)
    print("\n[OK] Gráfico guardado em part1_roc_comparison.png")


if __name__ == "__main__":
    main()
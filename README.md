# Systems Privacy - Project 2

## Part 1: New Correlation Function (`correlation.py`, `setup_multi.py`)
- **What it is:** Log-Compressed Time-Binned Cosine Cross-Correlation (dt=0.25s, lag +-12 bins).
- **Origin:** Inspired by windowed traffic analysis in Murdoch & Danezis (2005) and Zhu et al. (2004), replacing fragile IPAT alignment with log-compressed time bins.
- **How to run:** `python3 setup_multi.py && shadow --template-directory shadow.data.template shadow_multi.yaml && python3 correlation.py`

## Part 2: Chaff Traffic & Padding (`chaff_padding.py`)
- **Random (Poisson):** Inserts dummy packets with exponentially distributed inter-arrival times across the trace.
- **Constant-Rate:** Divides the trace into fixed slots and injects a dummy packet in every empty slot.
- **Adaptive (WTF-PAD):** Based on Shmatikov & Wang (2006) and Juarez et al. (2016); detects inter-burst gaps > 6x median active IPAT and injects decaying dummy bursts.
- **How to run:** `python3 chaff_padding.py`

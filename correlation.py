import sys
import numpy as np
from scapy.all import PcapReader
from scipy.stats import pearsonr

def extrair_ipats(pcap_path):
    """
    Lê um ficheiro PCAP e calcula o Inter-packet arrival time (IPAT)
    entre pacotes adjacentes. Retorna um array numpy.
    """
    print(f"A processar {pcap_path}...")
    timestamps = []
    
    # Usamos PcapReader em vez de rdpcap() para não esgotar a RAM com ficheiros grandes (26MB+)
    with PcapReader(pcap_path) as pcap_reader:
        for pacote in pcap_reader:
            # Opcional: Podes filtrar apenas pacotes TCP ou de um IP específico aqui, 
            # tal como o tcpdump faria na rede Docker.
            timestamps.append(float(pacote.time))
    
    # Calcula a diferença de tempo entre pacotes adjacentes (N-1 IPATs)
    ipats = []
    for i in range(1, len(timestamps)):
        ipats.append(timestamps[i] - timestamps[i-1])
        
    return np.array(ipats)

def cross_correlation_pearson(ipat_client, ipat_exit, max_lag=100):
    """
    Implementa a Cross-Correlation correndo o Pearson's R num loop com um 'lag' variável.
    """
    best_r = -1.0
    best_lag = 0
    
    # Limita as listas ao tamanho da mais pequena para a comparação de base
    n_min = min(len(ipat_client), len(ipat_exit))
    base_client = ipat_client[:n_min]
    base_exit = ipat_exit[:n_min]
    
    print(f"A calcular Cross-Correlation com Pearson's R (max_lag = ±{max_lag})...")
    
    for lag in range(-max_lag, max_lag + 1):
        if lag == 0:
            slice_c = base_client
            slice_e = base_exit
        elif lag > 0:
            # Desloca a lista do cliente para a frente
            slice_c = base_client[lag:]
            slice_e = base_exit[:-lag]
        else:
            # Desloca a lista do exit para a frente
            slice_c = base_client[:lag]
            slice_e = base_exit[-lag:]
            
        # Verifica se as listas têm tamanho suficiente para não dar erro estatístico
        if len(slice_c) > 2:
            r, _ = pearsonr(slice_c, slice_e)
            # Guarda a correlação se for a mais alta encontrada
            if r > best_r:
                best_r = r
                best_lag = lag
                
    return best_r, best_lag

if __name__ == "__main__":
    # Caminhos para os ficheiros PCAP filtrados
    ficheiro_cliente = "cliente_limpo.pcap"
    ficheiro_exit = "exit_limpo.pcap"
    
    try:
        # 1. Extração dos IPATs
        ipats_c = extrair_ipats(ficheiro_cliente)
        ipats_e = extrair_ipats(ficheiro_exit)
        
        print(f"\nLista de IPATs do Cliente gerada: {len(ipats_c)} elementos")
        print(f"Lista de IPATs do Exit gerada: {len(ipats_e)} elementos\n")
        
        # 2. Teste inicial do Pearson's R simples (sem lag)
        n_min = min(len(ipats_c), len(ipats_e))
        r_simples, _ = pearsonr(ipats_c[:n_min], ipats_e[:n_min])
        print(f"Correlação Simples de Pearson's R (Lag 0): {r_simples:.4f}\n")
        
        # 3. Cross-Correlation com Pearson's R num loop
        lag_maximo = 500 # Podes aumentar este valor se a rede tiver muita latência
        melhor_r, melhor_lag = cross_correlation_pearson(ipats_c, ipats_e, max_lag=lag_maximo)
        
        print(f"\n--- RESULTADO DA CORRELAÇÃO DE TRÁFEGO ---")
        print(f"Melhor coeficiente de correlação (R): {melhor_r:.4f}")
        print(f"Encontrado com o lag (desfasamento): {melhor_lag} pacotes")
        
    except FileNotFoundError as e:
        print(f"Erro: Ficheiro não encontrado - {e}")
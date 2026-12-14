import os
import shutil

N_CLIENTS = 6
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONF_DIR = os.path.join(BASE_DIR, "conf")
TEMPLATE_HOSTS = os.path.join(BASE_DIR, "shadow.data.template", "hosts")

SERVER_XML = """<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">
  <key attr.name="serverport" attr.type="string" for="node" id="d0" />
  <graph edgedefault="directed">
    <node id="start">
      <data key="d0">{port}</data>
    </node>
  </graph>
</graphml>
"""

CLIENT_XML = """<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">
  <key attr.name="socksproxy" attr.type="string" for="node" id="d7" />
  <key attr.name="peers" attr.type="string" for="node" id="d5" />
  <key attr.name="sendsize" attr.type="string" for="node" id="d3" />
  <key attr.name="recvsize" attr.type="string" for="node" id="d2" />
  <key attr.name="count" attr.type="string" for="node" id="d1" />
  <key attr.name="time" attr.type="string" for="node" id="d0" />
  <graph edgedefault="directed">
    <node id="start">
      <data key="d5">fileserver:{port}</data>
      <data key="d7">localhost:9000</data>
    </node>
    <node id="stream">
      <data key="d2">{recvsize}</data>
      <data key="d3">1 KiB</data>
    </node>
    <node id="pause">
      <data key="d0">{pauses}</data>
    </node>
    <node id="end">
      <data key="d1">8</data>
      <data key="d0">3600</data>
    </node>
    <edge source="start" target="stream" />
    <edge source="stream" target="end" />
    <edge source="end" target="pause" />
    <edge source="pause" target="start" />
  </graph>
</graphml>
"""

PROFILES = [
    ("512 KiB",  "2,4,6,8,10"),
    ("1 MiB",    "1,3,5,7,9"),
    ("768 KiB",  "3,5,7,9,11"),
    ("1536 KiB", "2,5,8,11,14"),
    ("600 KiB",  "1,4,6,9,12"),
    ("1200 KiB", "2,3,6,8,10"),
]

def main():
    src_client = os.path.join(TEMPLATE_HOSTS, "torclient")
    server_procs = []
    client_hosts = []

    for i in range(1, N_CLIENTS + 1):
        port = 8000 + i
        recvsize, pauses = PROFILES[(i - 1) % len(PROFILES)]

        srv_xml_path = os.path.join(CONF_DIR, f"tgen.server.{i}.graphml.xml")
        cli_xml_path = os.path.join(CONF_DIR, f"tgen.torclient.{i}.graphml.xml")
        with open(srv_xml_path, "w") as f:
            f.write(SERVER_XML.format(port=port))
        with open(cli_xml_path, "w") as f:
            f.write(CLIENT_XML.format(port=port, recvsize=recvsize, pauses=pauses))

        dst_client = os.path.join(TEMPLATE_HOSTS, f"torclient{i}")
        if os.path.exists(dst_client):
            shutil.rmtree(dst_client)
        shutil.copytree(src_client, dst_client)

        server_procs.append(f"""    - path: tgen
      environment: {{ OPENBLAS_NUM_THREADS: "1" }}
      args: ../../../conf/tgen.server.{i}.graphml.xml
      start_time: 1
      expected_final_state: running""")

        start_tgen = 1500 + (i - 1) * 3
        client_hosts.append(f"""  torclient{i}:
    network_node_id: 0
    host_options:
      pcap_enabled: true
      pcap_capture_size: 65535
    processes:
    - path: tor
      args: --Address torclient{i} --Nickname torclient{i} --defaults-torrc torrc-defaults -f torrc
      start_time: 900
      expected_final_state: running
    - path: tgen
      environment: {{ OPENBLAS_NUM_THREADS: "1" }}
      args: ../../../conf/tgen.torclient.{i}.graphml.xml
      start_time: {start_tgen}""")

    yaml_content = f"""general:
  stop_time: 30 min
  template_directory: shadow.data.template
network:
  graph:
    type: gml
    inline: |
      graph [
        directed 0
        node [
          id 0
          host_bandwidth_down "1 Gbit"
          host_bandwidth_up "1 Gbit"
        ]
        edge [
          source 0
          target 0
          latency "50 ms"
          jitter "5 ms"
          packet_loss 0.0
        ]
      ]
hosts:
  fileserver:
    network_node_id: 0
    processes:
{chr(10).join(server_procs)}
  4uthority:
    network_node_id: 0
    ip_addr: 100.0.0.1
    processes:
    - path: tor
      args: --Address 4uthority --Nickname 4uthority --defaults-torrc torrc-defaults -f torrc
      start_time: 1
      expected_final_state: running
  exit1:
    network_node_id: 0
    host_options:
      pcap_enabled: true
      pcap_capture_size: 65535
    processes:
    - path: tor
      args: --Address exit1 --Nickname exit1 --defaults-torrc torrc-defaults -f torrc
      start_time: 60
      expected_final_state: running
  exit2:
    network_node_id: 0
    host_options:
      pcap_enabled: true
      pcap_capture_size: 65535
    processes:
    - path: tor
      args: --Address exit2 --Nickname exit2 --defaults-torrc torrc-defaults -f torrc
      start_time: 60
      expected_final_state: running
  relay1:
    network_node_id: 0
    processes:
    - path: tor
      args: --Address relay1 --Nickname relay1 --defaults-torrc torrc-defaults -f torrc
      start_time: 60
      expected_final_state: running
  relay2:
    network_node_id: 0
    processes:
    - path: tor
      args: --Address relay2 --Nickname relay2 --defaults-torrc torrc-defaults -f torrc
      start_time: 60
      expected_final_state: running
  relay3:
    network_node_id: 0
    processes:
    - path: tor
      args: --Address relay3 --Nickname relay3 --defaults-torrc torrc-defaults -f torrc
      start_time: 60
      expected_final_state: running
  relay4:
    network_node_id: 0
    processes:
    - path: tor
      args: --Address relay4 --Nickname relay4 --defaults-torrc torrc-defaults -f torrc
      start_time: 60
      expected_final_state: running
{chr(10).join(client_hosts)}
"""
    with open(os.path.join(BASE_DIR, "shadow_multi.yaml"), "w") as f:
        f.write(yaml_content)
    print(f"[OK] Gerado shadow_multi.yaml com {N_CLIENTS} clientes simultâneos.")

if __name__ == "__main__":
    main()
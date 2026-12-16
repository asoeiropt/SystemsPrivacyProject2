# Part 3: N-1 Attack Defenses

This directory contains the threshold mix, the Lab 8 proxy and attack server, a client and receiver, and two defenses: mix-generated dummy messages and heartbeat loops. The client encodes message bodies before sending them. In the batch sent to the proxy listener, the mix hides sender and recipient fields and replaces bodies with fresh opaque tokens; receivers still get the original batch.

## Requirements

- Python 3
- NumPy and Matplotlib to run the evaluation script

Run the commands below from this directory. Open a separate terminal for each component.

## Run the evaluation

The evaluation starts and stops the mix, proxy, attack server, and heartbeat sender automatically. Run:

```bash
python eval_defenses.py
```

It prints the measured summary and writes `part3_results.json` and `part3_defense_results.png` in the current directory. It saves one component log per attack trial and per false-alarm trial in `part3_run_logs/`. The reported guess probability assumes each remaining candidate is equally likely; it is not a measured success rate for repeated guesses by an attacker.

## Run a defense manually

Start the mix first. Choose one mode:

```bash
# Baseline, without a defense
python mix_server.py --port 9000 --threshold 5 --mode undefended

# Add three mix-generated dummy messages to each batch
python mix_server.py --port 9000 --threshold 5 --mode dummies --mix-dummies 3

# Enable heartbeat monitoring
python mix_server.py --port 9000 --threshold 5 --mode heartbeat --hb-timeout 0.8

# Enable both defenses
python mix_server.py --port 9000 --threshold 5 --mode both --mix-dummies 3 --hb-timeout 0.8
```

In separate terminals, start the attack server and then the proxy:

```bash
python attack_server.py --victim alice --threshold 5 --mix-port 9000 --port 8080
```

```bash
python proxy.py --proxy-port 9001 --mix-port 9000 --attack-url http://127.0.0.1:8080
```

For `heartbeat` or `both` mode, start the heartbeat sender after the proxy:

```bash
python heartbeat.py --proxy-port 9001 --mix-port 9000 --interval 0.25
```

Start a receiver before sending the victim's message. The receiver connects directly to the mix and waits for the next batch:

```bash
python receiver.py --name bob --port 9000 --show-all
```

Send ordinary messages through the proxy. The attack server drops these while it waits for Alice:

```bash
python client.py --name carol --port 9001 --send dave "hello"
```

Then send the victim message:

```bash
python client.py --name alice --port 9001 --send bob "my secret"
```

In `heartbeat` and `both` modes, the mix may hold a full pool after detecting the attack. When the heartbeat sender resumes and the mix clears the alert, send one more ordinary message to trigger a flush of the held pool:

```bash
python client.py --name eve --port 9001 --send bob "follow-up"
```

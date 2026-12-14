# Part 3: N-1 Attack Defenses

- Indistinguishable HMAC wire format (nonce:ciphertext:mac) in mix_server.py, client.py, receiver.py.
- Mix-generated dummies (--mode dummies --mix-dummies K) + Heartbeat loop (heartbeat.py, --mode heartbeat).
- Run evaluation: python3 eval_defenses.py

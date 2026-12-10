# Run your own witness

Your witness keeps a full copy of the KeyWitness log and checks every entry before it cosigns.
If your app's trust file lists it in `required_witnesses`, **nobody can get your app to accept a
key your identity did not authorise without your witness agreeing**, including the log operator
and its own witnesses (tests R01–R04, `scripts/owner-witness-demo.sh`).

What it costs: one container (memory and disk grow with the log; not yet measured at scale), reachable by the
log over HTTPS. If it is down, the log keeps working for everyone else, but **your** app refuses
new proofs until it is back, so run it like any other production dependency.

## 1. Start it

You need the log's trust file (for the public test log: `lab/trust-public.json` in this repository).

```bash
make build                                   # release binaries + image keywitness-lab:dev
docker run -d --name keywitness-witness --restart unless-stopped \
  -p 127.0.0.1:8000:8000 \
  -v keywitness-witness:/var/lib/keywitness \
  -v "$PWD/lab/trust-public.json:/etc/keywitness/trust.json:ro" \
  -e TRUST_FILE=/etc/keywitness/trust.json \
  -e KEY_FILE=/var/lib/keywitness/witness.key \
  keywitness-lab:dev keywitness-witness
docker logs keywitness-witness | grep public_key
```

On first start it creates its key (`witness.key`, owner-only) and prints its public key. **Back up
the volume**: a lost key means a new witness, and every app that requires the old one must be
updated.

## 2. Make it reachable

Put it behind your usual HTTPS reverse proxy. The log needs only `POST /v0/add-checkpoint`;
`GET /v0/status` is useful for monitoring. Nothing else needs to be exposed. Example (nginx):

```nginx
location = /keywitness/v0/add-checkpoint { limit_except POST { deny all; } proxy_pass http://127.0.0.1:8000/v0/add-checkpoint; client_max_body_size 8m; }
location = /keywitness/v0/status         { limit_except GET  { deny all; } proxy_pass http://127.0.0.1:8000/v0/status; }
```

## 3. Register it with the log operator

Send the operator the public key and the URL prefix (`https://your.host/keywitness`). The operator
adds the URL to the log's `WITNESS_URLS`. Nothing else changes for anyone else.

## 4. Require it in your app

In your app's trust file, add the key to `witnesses` and to `required_witnesses`:

```json
"witnesses": ["…operator witnesses…", "<your public key>"],
"required_witnesses": ["<your public key>"]
```

Check: `curl https://your.host/keywitness/v0/status` shows the size growing with the log.

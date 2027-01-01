# Formal models (Tamarin)

Tamarin 1.12.0 and Maude 3.5.1. Everything here is **symbolic** (Dolev-Yao, perfect
cryptography). It proves properties of the *design*, not of the C code.

## Files

| file | what it is |
|---|---|
| `noisetftp.spthy.in` | source of the full model; `gen.py` expands `#ifdef` into the variants below |
| `noisetftp.spthy` | full model: Noise NNpsk0 handshake with Diffie-Hellman, option negotiation, many-block read and write, ERROR, compromise of the PSK and of either ephemeral secret |
| `noisetftp-buggy-early-error.spthy` | same, but the server answers a bad request before the client proves its keys |
| `noisetftp-records.spthy` | record layer only, ideal random session keys, unbounded block sequences |
| `noisetftp-records-buggy-reseal.spthy` | same, but a retransmission encrypts a changed buffer under the same nonce |
| `noisetftp-bounded.spthy` | record layer with block numbers 0..3 (all of its lemmas are proven) |
| `../stftp_wrq.spthy` | the earlier model, kept for comparison (7 lemmas, single block) |
| `logs/*.log`, `logs/SUMMARY.txt` | raw output of the run of the first five models |

## Run

    export PATH=/path/to/tamarin:/path/to/maude:$PATH
    tamarin/run-all.sh                 # all models
    tamarin/run-all.sh noisetftp       # one model (211 s)
    tamarin/prove.sh tamarin/noisetftp.spthy client_authenticates_server 120   # one lemma
    tamarin/summarize.sh               # rebuild logs/SUMMARY.txt from the logs

`LANG=C.UTF-8` is needed (the scripts set it). Edit only the `.spthy.in` files, then run
`python3 gen.py`.

## Results (official run, see `logs/SUMMARY.txt`)

Full model `noisetftp.spthy`, 16 verified, 2 falsified on purpose:

* executable: read, write and error traces exist
* session keys: `keys_*_secret_*` (secret unless the PSK leaked before the handshake, or leaked
  later together with an ephemeral secret of that session), `keys_fresh_*`, `client_keys_match`
* `client_authenticates_server`, `server_authenticates_client_injective`: agreement on
  operation, both session keys, file name and options; injective on the server side
* `error_only_after_proof`: no ERROR before the client's first valid record
* `data_sent_forward_secrecy`, `file_uploaded_forward_secrecy`: first block, with ephemeral compromise
* `request_secret_without_psk_leak`: the file name stays secret while the PSK is not leaked
* falsified, as documented limits: `filename_forward_secrecy` (the first request has no forward
  secrecy), `request_not_replayable` (a recorded request can be replayed; the server answers with a new session)

`noisetftp-records.spthy`, all verified: `nonce_unique` (by induction, 825 steps),
`download_unique`, `upload_unique` (a block is accepted at most once), `write_in_order`,
`read_in_order`, `error_only_after_proof`, key secrecy, executability.

`noisetftp-bounded.spthy`, all verified: `download_authentic`, `upload_authentic`, order for
blocks 2 and 3, `error_only_after_proof`, `client_error_authentic`, executability.

Buggy variants fail exactly the lemma they are meant to break: `nonce_unique` (reseal) and
`error_only_after_proof` (early error). That shows the lemmas have teeth.

## Receive window and repeated requests

Run by the author; logs are in `../results/tamarin/`.

| model | result |
|---|---|
| `noisetftp-window.spthy` (four blocks, window of two positions) | 4 verified |
| `noisetftp-window-buggy-nomark.spthy` | `delivered_once` falsified, as intended (`--prove=delivered_once --stop-on-trace=BFS`; no log kept) |
| `noisetftp-listener.spthy` (new and repeated requests) | 4 verified |
| `noisetftp-listener-buggy-repeat.spthy` | `one_eviction_per_request` falsified, as intended |

Slot counts, timers and the 256-entry limit of the listener's memory are abstracted away, so this
is not a proof of availability. These models are not composed with the others.

## What this does NOT establish

1. **Modular argument.** `nonce_unique`, uniqueness and ordering are proven with ideal keys. That
   the real keys are fresh and secret is proven in the full model (`keys_fresh_*`, `keys_*_secret_*`).
   Putting the two together is a manual argument, not a machine-checked composition.
2. **Bounds.** Authenticity and order of records are proven for at most 3 blocks. Forward secrecy
   of data is proven for the first block only. Unbounded induction over the block chain does not
   terminate automatically for these lemmas.
3. **Sequence arithmetic.** `w(n)` (the 16-bit wire number) is a public function. How the receiver
   rebuilds the 56-bit number is checked exhaustively in C (`tests/stftp/test-seq.c`), not in Tamarin.
4. **No code verification.** AEAD is ideal; X25519 low-order points, side channels, memory
   safety, timing, file system behaviour and denial of service are outside the model. The
   fixed length of the OACK is not modelled.
5. The "retransmission" in the fixed models is the attacker's ability to replay; the property
   that matters (one AEAD call per nonce) is expressed by `Sealed()` actions and the
   linear state, mirroring the C record cache. `test-record.c` checks the C side.
6. Abstract `neg(opts)`: the server's granted options are an arbitrary function of the requested ones.

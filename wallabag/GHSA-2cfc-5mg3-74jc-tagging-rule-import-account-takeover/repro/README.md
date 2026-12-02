# Reproduction

Run this only on an instance you own. `poc.py` changes the victim's password.

## Lab

`compose.yaml` starts the official `wallabag/wallabag:2.6.17` image on `127.0.0.1:8080` and a local mail sink, so the password reset mail can be sent. Nothing else is changed from the image defaults.

```bash
docker compose up -d
```

Log in as the default `wallabag` admin and create two ordinary users, `alice` (attacker) and `bob` (victim). As bob, save any entry and tag it `recipes`. Bob must use the label before alice does.

## Manual check

As alice, import `rules-manual-check.json` on Config, Tagging rules, Import. Save an entry tagged `recipes`, then update its content through the API so the rules run (`ID` is alice's entry id, `TOKEN` is alice's API token):

```bash
curl -X PATCH http://127.0.0.1:8080/api/entries/ID.json \
  -H "Authorization: Bearer TOKEN" -H "Content-Type: application/json" \
  -d '{"content":"<p>any text</p>"}'
```

On 2.6.17 the response lists `owner-is-bob` and `email-read`, and not `owner-is-alice`. `manual-check-response.json` is a saved response from our lab (the attacker there was a third user, `carol`). On 2.6.18 the fix (commit 694ee73) rejects the import.

## Full chain

```bash
ATTACKER_PASSWORD=... python3 poc.py --base http://127.0.0.1:8080 --attacker alice --victim bob --tag recipes
```

Python standard library only. `poc-output.txt` is the output of a run on a fresh instance.

# Reproduction

Run this only on an instance you own. The lab below is local and uses lab passwords.

## Lab

`compose.yaml` starts two EspoCRM instances from the official images, on loopback only:

| Instance | Address | Image |
| --- | --- | --- |
| vulnerable | `http://127.0.0.1:9584` | `espocrm/espocrm:10.1.4-apache` |
| fixed | `http://127.0.0.1:9585` | `espocrm/espocrm:10.1.5-apache` |

```bash
docker compose up -d
# wait until http://127.0.0.1:9584 and :9585 show the login page, then:
python3 setup.py http://127.0.0.1:9584
python3 setup.py http://127.0.0.1:9585
```

`setup.py` logs in as the lab administrator and creates:

- the role "Limited": Opportunity read all, stream all, field `amount` read no and edit no;
- the regular user `ua` with only that role;
- the opportunity "Stream Probe Deal" with amount 50000, then changes the amount to 73000.

It prints the opportunity's id.

## Run

```bash
./poc.sh http://127.0.0.1:9584 <opportunity id>
./poc.sh http://127.0.0.1:9585 <opportunity id>
```

The script needs `bash`, `curl` and `python3`, and uses only the login of `ua`. It shows that the record and a filter on `amount` do not reveal the value, that the stream returns the update note with its values removed, and then tests six guesses with a `contains` condition on the note `data`.

- `poc-output-10.1.4.txt`: the guesses `"amount":73`, `"amount":5`, `"amount":73000` and `"amount":50000` return `total=1`; `"amount":74` and `"amount":6` return `total=0`.
- `poc-output-10.1.5.txt`: every guess is refused with 403, `Not allowed 'data' attribute in where.`

## Clean up

```bash
docker compose down -v
```

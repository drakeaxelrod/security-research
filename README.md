# security-research

Published vulnerability research by Drake Axelrod.

Each entry here covers an issue that has been reported to the maintainers through coordinated disclosure, fixed, and made public. An entry holds the advisory text, a root-cause writeup, and the material needed to reproduce the issue on your own build.

Work that is still under embargo is not in this repository.

## Layout

One folder per project, one folder per finding inside it:

```
<project>/<advisory-id>-<short-name>/
  README.md      writeup: summary, affected versions, root cause, fix
  advisory.md    the report as sent to the maintainers
  repro/         reproducer input and build notes
```

Each write-up starts with a block of front matter (title, advisory, scores, authors, related reading). [drake.sh](https://drake.sh/research) builds its research pages from these files, so a finding is written once, here.

## Published findings

| Project | Finding | Advisory | Fixed in | Authors |
|---|---|---|---|---|
| wallabag | [Account takeover through imported tagging rules](wallabag/GHSA-2cfc-5mg3-74jc-tagging-rule-import-account-takeover) | [GHSA-2cfc-5mg3-74jc](https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc) | 2.6.18 | Drake Axelrod, Simon Nilsson |
| rclone | [Reading outside the served root through planted symlinks in rclone serve](rclone/GHSA-5wv3-crj9-jw4r-serve-links-symlink-read) | [GHSA-5wv3-crj9-jw4r](https://github.com/rclone/rclone/security/advisories/GHSA-5wv3-crj9-jw4r) | 1.76.1 | Drake Axelrod, Simon Nilsson, Mattias Döj, Jesse Watson, Patrik Jezierski, Magdalena Glinkowska |
| EspoCRM | [Recovering hidden field values through the stream filter](espocrm/GHSA-h9ff-3q26-2v3h-stream-where-hidden-field-values) | [GHSA-h9ff-3q26-2v3h](https://github.com/espocrm/espocrm/security/advisories/GHSA-h9ff-3q26-2v3h) | 10.1.5 | Drake Axelrod, Simon Nilsson, Mattias Döj |

## Use

Reproduce only on software you run yourself.

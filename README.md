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

## Published findings

| Project | Finding | Advisory | Fixed in | Authors |
|---|---|---|---|---|
| wallabag | [Account takeover through imported tagging rules](wallabag/GHSA-2cfc-5mg3-74jc-tagging-rule-import-account-takeover) | [GHSA-2cfc-5mg3-74jc](https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc) | 2.6.18 | Drake Axelrod, Simon Nilsson |

## Use

Reproduce only on software you run yourself.

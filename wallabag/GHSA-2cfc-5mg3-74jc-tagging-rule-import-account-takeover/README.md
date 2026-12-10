---
slug: wallabag-tagging-rule-import-account-takeover
title: Account takeover through imported tagging rules in wallabag
description: "Unvalidated tagging rule imports in wallabag 2.4.0 to 2.6.17 let a user steal another user's reset token. The advisory rates the path 8.8 (high)."
og:
  title: Account takeover through imported tagging rules in wallabag
  description: How an unvalidated JSON import in wallabag turned the tagging rule engine into a cross-user oracle, and how we used it to take over another account. The advisory, GHSA-2cfc-5mg3-74jc, rates the same import path as remote code execution (CVSS 8.8).
coauthors:
  - simon
createdAt: 2026-12-02
updatedAt: 2026-12-03
publish: 2026-12-02
draft: false
tags:
  - Vulnerability Research
  - wallabag
  - Account Takeover
  - Broken Access Control
  - Input Validation
  - PHP
  - Coordinated Disclosure
research:
  id: GHSA-2cfc-5mg3-74jc
  kind: advisory
  product: wallabag 2.4.0 to 2.6.17
  # The advisory's score. It merges reports of the import path, including the
  # code execution case; our account-takeover score is in the article's table.
  cvss: 8.8
  cvssVector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
  status: patched
  disclosed: 2026-11-19
  advisory: https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc
  # The article opens with its own facts table (both scores, CWE, fixed version).
  card: false
related:
  - title: "Security research"
    href: "/notes/research"
    description: "Other disclosed findings, with severity and fix status."
  - title: "Planted symlinks in rclone serve"
    href: "/notes/research/rclone-serve-links-symlink-read"
    description: "Another finding where a second input path skipped the check the first one had."
  - title: "Authentication bypass"
    href: "/notes/web/authentication-bypass"
    description: "More password reset and account takeover bugs to test for."
  - title: "Business logic flaws"
    href: "/notes/web/business-logic-flaws"
    description: "For import and export features that trust data they wrote themselves."
---

# Account takeover through imported tagging rules in wallabag

By Drake Axelrod and Simon Nilsson.

## What we found

[wallabag](https://github.com/wallabag/wallabag) is a self-hosted read-it-later application. Users save articles, and tagging rules tag them automatically (for example, `domainName = "github.com"` adds the tag `dev`).

Rules created in the settings form are checked against an allow-list of variables and operators. Rules imported from a JSON file were not. An imported rule can therefore use any property path the rule engine can resolve, and the engine resolves paths through object relations. Starting from the attacker's own entry, a rule can reach another user's account through a tag the two of them share, and test any field on it.

We used this to read a victim's password reset token, set a new password and log in as the victim. The maintainers fixed it in wallabag 2.6.18 and published [GHSA-2cfc-5mg3-74jc](https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc), one advisory for the same import path that credits ten reporters, ours among them. Because rules are compiled to PHP when they run, the advisory treats the import as remote code execution and rates it CVSS 8.8 (high). We did not demonstrate code execution. This write-up covers the account takeover we reported.

| | |
| --- | --- |
| Product | wallabag |
| Affected | 2.4.0 to 2.6.17 |
| Fixed | 2.6.18 |
| Advisory | [GHSA-2cfc-5mg3-74jc](https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc) |
| Advisory score | CVSS 3.1 8.8, high, `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (code execution) |
| Advisory CWE | CWE-20 (improper input validation), CWE-94 (code injection) |
| Our score | CVSS 3.1 6.8, `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N`, for the account takeover alone |
| Our CWE | CWE-20, CWE-863 (incorrect authorization) |

> **Note:** If you run wallabag, upgrade to 2.6.18 or later, clear `var/cache`, and review the tagging rules your users have stored. Until you can upgrade, turn off public registration and remove tagging rules belonging to users you do not trust.

## How tagging rules work

A tagging rule is a condition plus a list of tags. When an entry is saved or updated, wallabag evaluates each of the owner's rules against the entry and adds the tags of every rule that matches. Rules are evaluated by [RulerZ](https://github.com/K-Phoen/rulerz), which compiles the rule text into PHP and runs it against the `Entry` object.

The settings form validates the `rule` field with the `ValidRule` constraint. It allows nine variables (`title`, `url`, `isArchived`, `isStared`, `content`, `language`, `mimetype`, `readingTime`, `domainName`) and twelve operators (comparisons, `is`, `and`, `or`, `not`, `matches` and `notmatches`). A rule such as `user.email = "x"` is rejected with "The variable « user.email » does not exist."

The same tab has an import button that takes a JSON file of rules. That is where the check was missing.

## Root cause

In wallabag 2.6.17, the import handler in `src/Wallabag/CoreBundle/Controller/ConfigController.php` built a `TaggingRule` for each object in the uploaded file and saved it straight away:

```php title="ConfigController.php (2.6.17)"
$content = json_decode(file_get_contents($file->getPathname()), true);

if (\is_array($content)) {
    foreach ($content as $rule) {
        $taggingRule = new TaggingRule();
        $taggingRule->setRule($rule['rule']); // [!code highlight]
        $taggingRule->setTags($rule['tags']);
        $taggingRule->setConfig($config);
        $this->entityManager->persist($taggingRule);
    }

    $this->entityManager->flush();
```

The validator never runs, so any rule text is stored. On its own that would only matter if the rule engine could reach data the user should not see. It can.

RulerZ resolves a dotted variable with Symfony PropertyAccess. PropertyAccess tries a getter for each segment, and it also calls a public method with the same name as the segment. That lets a rule walk relations:

```text
tags.first.entries.first.user.confirmationToken >= "a"
```

Read left to right:

1. `tags` is the tag collection of the attacker's entry.
2. `first` calls `Collection::first()`, the entry's oldest tag.
3. `entries` calls `Tag::getEntries()`, every entry carrying that tag.
4. `first` is the oldest of those entries.
5. `user` is the owner of that entry.
6. `confirmationToken` is that user's password reset token.

The step that crosses accounts is 3. Tags in wallabag are rows shared by label: when two users both tag something `recipes`, they point at the same `Tag` row. `Tag::getEntries()` returns the entries of every user on the instance who has used that label.

## Turning a match into a read

A rule cannot return a value. It can only match or not match. When it matches, wallabag adds the rule's tag to the attacker's entry, and the attacker sees that tag in the API response. That is one bit per rule.

String comparison with `>=` is case-sensitive and byte-ordered, so the attacker can read a secret one character at a time. For each position, import one rule per candidate character, each with its own tag:

```json title="rules.json (position 0)"
[
  {"rule": "tags.first.entries.first.user.confirmationToken >= \"-\"", "tags": ["k0x0"]},
  {"rule": "tags.first.entries.first.user.confirmationToken >= \"0\"", "tags": ["k0x1"]},
  {"rule": "tags.first.entries.first.user.confirmationToken >= \"1\"", "tags": ["k0x2"]}
]
```

The real file has 64 rules, one for each character a reset token can contain. After the import, the attacker updates their own entry through the API. That re-runs the rules, and the response lists the tags that matched. The highest matching candidate is the next character. The next round imports 64 rules with that character as a prefix.

wallabag's reset tokens are 43 characters, so the read takes 44 rounds: 43 for the characters and one that matches nothing and marks the end.

## The full chain

Our lab ran the official `wallabag/wallabag:2.6.17` Docker image. The only change from the defaults was an outgoing mail server (a local sink nobody read), so that password reset mail could be sent. Two ordinary users existed: `alice` as the attacker and `bob` as the victim. Bob had saved an entry tagged `recipes` before Alice did.

<!-- steps -->

### Confirm the path lands on the victim

Alice imports two rules, one comparing `tags.first.entries.first.user.username` to `bob` and one to `alice`, and updates her own `recipes` entry. Only the `bob` rule adds its tag. The control rule tells her she is reading Bob's account and not her own.

### Request a password reset for the victim

Without logging in, Alice submits Bob's username on the "forgot password" page. wallabag stores a fresh `confirmationToken` on Bob's account and mails him a link. Alice never sees the mail.

### Read the token

Alice runs the 44 rounds above. At the end she imports two more rules: one testing the recovered token for equality, and one with the last character changed. Only the first matches.

### Reset the password and log in

Alice opens `/resetting/reset/<token>` without a session, sets a new password, and logs in as Bob. She can now read, change and delete everything in Bob's account.

<!-- /steps -->

Our proof-of-concept script does all of this with Alice's own login and anonymous requests. A run on a fresh instance:

```text title="poc.py output (token shortened)"
== ATTACK (attacker session and anonymous requests only) ==
[1] logged in as attacker 'alice'
[2] created own entry 2 with tag 'recipes'
[3] precondition: first entry on tag 'recipes' belongs to 'bob': True (control rule for attacker name matched: False)
[4] victim reset token is null before the reset request: True
[5] anonymous password reset request for 'bob' sent (HTTP 200). The mail goes to the victim; the attacker never sees it.
[7] recovered token 60fYYD... (43 chars); equality rule matched: True, altered-token control matched: False
[8] opened the reset form with the token (HTTP 200) and set a new password (HTTP 200, landed on /)
== EFFECT (attacker logs in as the victim with the new password) ==
[9] login as 'bob' with attacker-chosen password: True
    account email shown on /config: bob@lab.invalid
requests sent: attacker 147, anonymous 3
```

The whole attack took 150 requests. We checked separately on the server that Bob's old password no longer worked.

The script and the rule files are in the [security-research repository](https://github.com/drakeaxelrod/security-research/tree/main/wallabag/GHSA-2cfc-5mg3-74jc-tagging-rule-import-account-takeover). It changes the victim's password, so run it only against an instance you own.

## Preconditions and limits

The attack is real but needs a few things to line up, which is why we scored it lower than the vendor did.

- The attacker needs an account. The Docker image ships with registration turned off. The source default in `app/config/parameters.yml.dist` has it on.
- The instance needs working outgoing mail, and the victim receives a reset email they did not ask for.
- The attacker and victim need a tag label in common, and the victim must have used it first. In a separate manual test, `entries.last` in place of `entries.first` reached the most recent user on the label instead. The username rule from step 1 tells the attacker whether a guessed label leads to the intended victim, so labels can be tried until one fits.
- We did not test a victim with two-factor authentication enabled, and we did not take over an administrator. With an administrator as the first user on a tag, rules on `username` and `superAdmin = true` matched, so the same read works against an admin account.

The path reaches other fields on the victim's `User` as well. From the code, that includes the password hash, the RSS feed token, the two-factor secret and API client secrets, plus the contents of the victim's entries. We only demonstrated the username, email, an entry title and the reset token.

## The fix

wallabag 2.6.18 fixed it in two places.

The import now runs every rule through the same validator as the form, and rejects the whole file if any rule fails ([694ee73](https://github.com/wallabag/wallabag/commit/694ee7320f9bc3457203902e7cd7db9351ee3718), simplified in [9c9bdad](https://github.com/wallabag/wallabag/commit/9c9bdad2f9371e0fea5a574ba05ceb350fb29b67)). The same commit adds a check against control characters in rules, and applies the import validation to the "ignore origin" rules too.

Rules imported before the upgrade are still in the database. `RuleBasedTagger` now validates each stored rule before it evaluates it, and skips and logs any rule that fails ([8484d28](https://github.com/wallabag/wallabag/commit/8484d2865fadc4414ef64bcba8506103be6bbe0e)). A rule planted before the upgrade stops working once 2.6.18 is running.

Both changes match what we suggested in the report: validate on import, and enforce the allow-list where rules are evaluated so stored rules cannot walk relations either.

## Checking an existing instance

After upgrading, look through the tagging rules your users have stored. A legitimate rule only uses the nine variables listed earlier. Anything with a dotted path (`tags.first...`, `user...`, `.entries`) or a long run of near-identical rules that differ by one character came from the import path and should be removed. Rules that fail validation are also logged by 2.6.18 when they are skipped.

## Timeline

| Date | Event |
| --- | --- |
| 2026-11-18 | Reported to the maintainers through a GitHub private vulnerability report |
| 2026-11-19 | Maintainers closed our report and handled it in one advisory for the import path |
| 2026-11-19 | wallabag 2.6.18 released, [GHSA-2cfc-5mg3-74jc](https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc) published |
| 2026-12-02 | This write-up published |
| 2026-12-03 | Write-up updated for the merged advisory and its 8.8 rating |

The maintainers fixed it the day after our report. Other researchers found the same import path independently, and the advisory merges the reports into one and credits ten reporters. With the code execution case included, it is rated 8.8 (high).

## References

- [GHSA-2cfc-5mg3-74jc](https://github.com/wallabag/wallabag/security/advisories/GHSA-2cfc-5mg3-74jc): vendor advisory
- [wallabag 2.6.18 release](https://github.com/wallabag/wallabag/releases/tag/2.6.18)
- [Import validation fix (694ee73)](https://github.com/wallabag/wallabag/commit/694ee7320f9bc3457203902e7cd7db9351ee3718)
- [Evaluation-time check (8484d28)](https://github.com/wallabag/wallabag/commit/8484d2865fadc4414ef64bcba8506103be6bbe0e)
- [RulerZ](https://github.com/K-Phoen/rulerz) and the [Symfony PropertyAccess component](https://symfony.com/doc/current/components/property_access.html)
- [Report, PoC and lab setup](https://github.com/drakeaxelrod/security-research/tree/main/wallabag/GHSA-2cfc-5mg3-74jc-tagging-rule-import-account-takeover)
- [advisory.md](advisory.md): the report as sent to the maintainers <!-- public-only -->
- [repro/](repro): the lab and scripts <!-- public-only -->

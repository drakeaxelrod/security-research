# Stream `where` on Note data reveals current and past values of fields hidden by field-level security

## Summary

The record stream endpoint accepts a `where` clause on the Note `data` column. For audited fields that column stores the old and new value of every change. The fix for GHSA-mr36-xx82-qf6h removes those values from the stream output, but the search still runs on the stored data. A user whose role sets an audited field to read "no" can test guesses with a `contains` condition and recover the current value and every earlier value of that field.

## Affected

- EspoCRM 10.1.4 (commit `87b51c7`), Docker image `espocrm/espocrm:10.1.4-apache`, default settings. Tested there.
- `master` at `6eac615` has no change in `Tools/Stream` or `Core/Select`.

## Root cause

`Tools/Stream/Service.php` (lines 927 to 932) stores the changed values in the note:

```php
$note->setData([
    Note::DATA_ATTR_FIELDS => $updatedFieldList,
    Note::DATA_ATTR_ATTRIBUTES => [
        'was' => (object) $was,
        'became' => (object) $became,
    ],
```

`Tools/Stream/RecordService/QueryHelper.php` (lines 70 to 85) applies the caller's search parameters to the Note query with `withWherePermissionCheck()`. That check looks at Note's own forbidden attributes; `data` is not one of them, and the field-level rules of the parent entity are never consulted. `Tools/Stream/NoteAccessControl.php` removes the hidden values only from the returned notes.

## Reproduction

Role "Limited": Opportunity read all, stream all; field level `amount` read no, edit no (`amount` is audited by default). Regular user `ua` has only this role. Admin creates Opportunity "Stream Probe Deal" with amount 50000 and then changes it to 73000.

1. Control. A `where` on the hidden field is refused:

   ```
   GET /api/v1/Opportunity?where[0][type]=greaterThan&where[0][attribute]=amount&where[0][value]=1
   -> 400, X-Status-Reason: Forbidden attribute 'amount' in where.
   ```

2. Control. The stream returns the Update note with the values removed:

   ```
   GET /api/v1/Opportunity/a9ea4e52d5db60dd8/stream
   -> Update note, "data": {"fields": [], "attributes": {"was": {}, "became": {}}}
   ```

3. Search the stored note data:

   ```
   GET /api/v1/Opportunity/a9ea4e52d5db60dd8/stream?where[0][type]=contains&where[0][attribute]=data&where[0][value]="amount":73
   -> "total":1
   ...value="amount":74  -> "total":0
   ...value="amount":5   -> "total":1   (previous value 50000)
   ...value="amount":6   -> "total":0
   ```

## Impact

Any user with stream access to a record can recover the values of audited fields their role hides, including every past value, which the record itself never showed them. This applies to any audited field (amounts, statuses, enums, custom audited fields). `GET /api/v1/Stream`, the global stream and user streams use the same query helper; I tested only the record stream.

Suggested CVSS 3.1: `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` (4.3).

## Suggested fix

Do not accept `data` (and other internal Note attributes) in caller-supplied `where`, `textFilter` and order on the stream endpoints, for example by adding them to Note's forbidden attributes for non-admin users, or by building the stream `where` through an allow-list (`type`, `createdAt`, `createdById`, `parentType`, `parentId`).

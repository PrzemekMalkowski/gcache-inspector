# Changelog

## 0.2.6

### Fixed
- On-demand page files (`gcache.page.*`) reported absurd seqno ranges
  (e.g. `128 – 9169891791288139776`) and attributed too few write-sets.
  Buffer headers in page files carry `store == BUFFER_IN_PAGE (2)`, but the
  header scan only accepted `BUFFER_IN_RB (1)`, so real headers were skipped and
  random bytes were mistaken for headers. Both store types are now accepted
  (the existing size-chaining check still rejects false matches).

## 0.2.5
- Read write-set timestamps and filter by seqno (`--seqno`); `--limit` now also
  applies to decoded rows.

## 0.2.0
- Support for encrypted GCache files.

## 0.1.0
- Initial release.

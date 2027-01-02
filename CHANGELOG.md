# Changelog

What each version brings, newest first. A version is released when its signed tag `v<version>` is in this repository.

## Unreleased

- The README and `.github/CODEOWNERS` say what the rulesets of this repository hold today: the four required checks, that no
  approving review is required, that the organisation's administrators can bypass the ruleset, and that CodeQL runs.

## 2.1.1

- A list of findings has a limit, and so have its pointers together and the depth of the walk. What was not judged is a finding of the code
  `DOC_UNJUDGED`, never clean: its sentence names `too-many` or `too-deep`.
- No document (`null`) is a finding of that code too.
- `high-entropy` judges any 32 characters in a row between two slashes, and knows upper-case base32. A W3C trace context alone is no finding.
- `connection-password` also begins after a comma, and every space beyond ASCII, a line separator and a blank braille pattern are read as a
  space by every rule.
- `pem-private-key` knows the header of an OpenPGP private key.
- A finding as text stands on one line; its pointer is the one of RFC 6901 as before.
- The README's example refuses a member name that comes twice, and says what to store.
- The vectors carry two new parts, `spaces` and `limits`. Everybody who replays them in another language takes both.

No public signature changed. A document that was clean may have a finding now.

## 2.1.0

The first release, `de.dappit:iron-common-document-shapes`:

- the secret shapes: seven closed rules over a JSON document's member names and strings;
- four readings of every text: as it is written and without the signs nobody sees, each also with its full-width forms as ASCII;
- a test-jar with the secret shapes' vectors, for the same rules in another language.

A finding names the place and the rule, never the value. The rules find shapes: no finding is no proof that a document is
clean. Nothing in it is certified.

# Changelog

What each version brings, newest first. A version is released when its signed tag `v<version>` is in this repository.

## 3.0.0

- A finding names its rule: `DocumentIssue` has a fourth component, `rule`, with a rule id, or `unreadable`, `too-many` or `too-deep`
  under `DOC_UNJUDGED`. `SecretShapes.TOO_MANY` and `SecretShapes.TOO_DEEP` stand beside `UNREADABLE`. A program reads the rule there,
  never in the sentence.
- A finding has a code and a place: a null code or a null path is refused with a `NullPointerException` whose sentence names it.
- A finding as text shows the rule after the sentence, and writes a backslash as two, so the line says whether a name held a sign or
  the letters of its number.
- The test-jar holds the vectors, `VectorFiles` and `SecretShapesReplayTest` alone.
- Every timed scan of the tests has one wide limit, and the scans that had a tight one read several hundred thousand characters or more.
- GitHub's updater proposes the pins of the actions every week (`.github/dependabot.yml`); the pin of omphalos and the parent's
  version move together, by hand.

What a caller has to change:

- **A record pattern.** `case DocumentIssue(String code, String path, String message)` no longer compiles: the pattern has four parts,
  `DocumentIssue(String code, String path, String message, String rule)`. Classes compiled against 2.1.2 still link and run; what
  follows holds for them too.
- **Equality.** `new DocumentIssue(code, path, message)` still compiles and builds a finding whose rule is `null`. It is not equal to a
  finding of `SecretShapes.issues`, which names its rule: a test that compares the two builds its expected finding from four parts,
  or compares `code()`, `path()` and `message()`.
- **The text of a finding.** `toString()` ends with `, rule=…]`, and a backslash in a name or a sentence stands twice. A program that
  reads this line reads `rule()`, `path()` and `message()` instead.
- **A null.** `new DocumentIssue(null, …)` and `new DocumentIssue(code, null, …)` throw a `NullPointerException`. The root is the
  path `""`.
- **A finding as JSON.** A program that writes a `DocumentIssue` with Jackson writes a member `rule` too, and one that reads a
  finding without `code` or `path` is refused.
- **The test-jar.** It no longer holds `JsonPointersTest`, `PublicSurfaceTest`, `ReadmeExampleTest`, `RepositoryFiles`,
  `RepositoryFilesTest`, `RepositoryWordsTest` and `SecretShapesLinearTest`. A build that ran them from the test-jar
  (`dependenciesToScan`) runs `SecretShapesReplayTest` alone.

No rule changed: a text is a finding in 3.0.0 exactly when it is one in 2.1.2.

## 2.1.2

- The README and `.github/CODEOWNERS` say what the rulesets of this repository hold today: the four required checks, that no
  approving review is required, that the organisation's administrators can bypass the ruleset, and that CodeQL runs.
- `jwt` reads an unsecured token: a header, a payload and an empty signature.
- `auth-header` reads the credentials of any scheme after the header's name (`Authorization: Token …`, `Proxy-Authorization`), and a tab
  between the scheme and the credentials.
- `connection-password` reads `password=`, `passwd=` and `pwd=` wherever the word stands: after a dot, a low line, a hyphen, a quote, a
  bracket, a colon or letters.
- `high-entropy` judges 32 characters in a row that are letters of one case and digits: capitals and digits, and small letters and digits
  whose digits stand in three places or more.
- `auth-header` reads words of a closed list after `Basic` or `Bearer` as prose where no header's name stands before them: "basic
  authentication" is no finding. The vectors hold the list (`proseWords`); a word it does not hold is credentials. After
  `Authorization` and `Basic` or `Bearer` every run is credentials.
- `connection-password` takes a value that is one reference (`${name}`, `{{ name }}`), empty quotes or a mask of one sign (`""`, `***`)
  for no password. After a reference only a quote or a closing bracket may stand: `${NAME}plus-text`, `${NAME},text` and
  `${NAME:-default}` are values, and so are signs that differ. A quote in a value opens a stretch that is read to the quote that closes it, over
  blanks and line breaks, with a reference in it or without.
- The README says what `url-userinfo` reads: a user, with or without a password. `ssh://git@host/…` is a known false positive.
- A finding as text shows a sign beyond the first 65536 characters that nobody sees as its number, and half of a surrogate pair alone too.
- `SecretShapes.UNJUDGED` holds the code `DOC_UNJUDGED`. A list of findings cannot be changed: a caller that sorts it, adds to it or
  clears it gets an `UnsupportedOperationException` and copies the list first (`new ArrayList<>(issues)`). A null where a text or a
  token belongs is refused with a `NullPointerException` whose sentence names it.
- Git checks every text out with a line feed (`.gitattributes`), the tests read the repository with the line ends of Windows too and
  find its root when they are started outside Maven, and `.gitignore` names `__pycache__/`.
- The scanners are kept in this repository. The secret scan reads its lists of excuses at the base of a range, and ends with 2 and the
  name of what to set when no range or no folder of local secret values is named. The third-party texts are judged in this repository
  when no other is named.
- The vectors carry the hits and near misses of these rules. Everybody who replays them in another language takes the file whole.

No public signature changed; `SecretShapes.UNJUDGED` is new. Two things a caller can notice: a document that was clean may have a
finding now, and a finding may be gone; and a list of findings refuses every change.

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

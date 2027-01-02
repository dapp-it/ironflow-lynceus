# ironflow-lynceus

[![tests](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/ci.yml)
[![scans](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/scans.yml/badge.svg?branch=main)](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/scans.yml)

Lynceus saw through anything. This library finds a secret in a document by its shape. It reads a JSON document (Jackson's
`JsonNode`), and each finding names the place and the rule, never the value: not in a message or a `toString`, and it
writes no log. The JDK and Jackson alone, no Spring.

**Who it is for:** Java developers who take in JSON documents and want to find a password or a key in them before they
store, log or send them.

## An example

Look for secrets in one document. The classes of this library are in `de.dappit.iron.documents`:

```java
JsonMapper json = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
JsonNode document = json.readTree("""
        {"name": "orders", "database": "postgres://app:changeme@db/orders"}
        """);

List<DocumentIssue> secrets = SecretShapes.issues(document);
```

`secrets` holds one finding, at `/database`. A finding says where and by which rule, and never repeats the value.

The mapper of the example refuses a text that holds one member name twice: a tree keeps one value for a name. What was judged is the
tree, so store, log or send the tree, not the text it was read from.

## How to add it

**Your own program must run on Java 25** or later. The library's classes are built for it, and an older Java refuses to load them.

```xml
<dependency>
    <groupId>de.dappit</groupId>
    <artifactId>iron-common-document-shapes</artifactId>
    <version>2.1.2</version>
</dependency>
```

No registry holds it. You build it from its signed tag, `v<version>`, and install it into your local Maven repository. As long
as the tag is not here, that version is not released.
Clone [ironflow-omphalos](https://github.com/dapp-it/ironflow-omphalos)
beside this repository, at its signed tag for the version that `<parent>` names in [pom.xml](pom.xml).
Then, in the folder of this repository, with JDK 25 and Maven 3.10.0 or later:

```bash
(cd ../ironflow-omphalos && mvn -B -ntp install)
mvn -B -ntp install
```

Jackson 3 is not brought along: your build needs `tools.jackson.core:jackson-databind`, which Spring Boot 4 programs with JSON
have already.

## What it is

- **`SecretShapes`**: a member's name or a string shaped like a credential, by seven closed rules in one order: a PEM or
  OpenPGP private key, a JSON Web Token (signed, or unsecured with an empty signature), a known token prefix, the userinfo of a URL (a user, with or without a password),
  the credentials of an `Authorization` header (of any scheme after the header's name, and after `Bearer` or `Basic` without it), a password
  after `password=`, `passwd=` or `pwd=` (in a connection string, a property or an option), and a long run of high entropy: whole, between two
  slashes, or any 32 characters in a row between them, drawn as base64, hex, or letters of one case and digits (base32, base36). A W3C trace context (`traceparent`) alone is none. Words after `Basic` or `Bearer` without the header's name are prose, a value that is one reference (`${name}`, `{{ name }}`),
  empty quotes or a mask of one sign (`""`, `***`) is no password. Every rule reads a text as it is
  written and without the signs nobody sees (a zero-width space, a soft hyphen, a mark of direction and the others of a closed
  list), and each of the two once more with its full-width letters, digits and signs as ASCII and every other space as a space. What one of the four shows is
  found. There is no override: a false positive is fixed by rewording. A value that cannot be read as text is a finding of its
  own, never "clean", and so is no document at all (`null`).
- **Limits**: one list holds 10,000 findings at most, and their pointers 1,000,000 characters together. The next finding ends the list
  with one of the code `DOC_UNJUDGED` at the root (`too-many`): the rest was not judged. An array or object below 1,000 levels is a
  finding of that code too (`too-deep`). An empty list alone means that every place was read and no rule matched. `SecretShapes.UNJUDGED` holds that code. A list of findings
  cannot be changed, and it holds one finding per member: two members of one object whose names are shaped like a secret are two equal findings at that object.
- **`DocumentIssue`** and **`JsonPointers`**: a finding on a document (code, RFC 6901 pointer, sentence, rule), on one line as text, and the one builder of its
  pointer. A program reads the rule from `rule()`, never from the sentence: a rule id, or `unreadable`, `too-many` or `too-deep` under
  `DOC_UNJUDGED` (`SecretShapes.UNREADABLE`, `TOO_MANY`, `TOO_DEEP`). A finding has a code and a place; a null for either is refused.
- **Its test-jar**, with `vectors/secret-shape-vectors.json`: every rule's hits and near misses, the closed lists of the unseen
  signs and the spaces, and the limits, so that the same rules written in another language replay the same file. Every value in it, and in the tests, is
  invented, reserved or published as an example; none opens anything or belongs to anybody. With the tests run the guards of
  [ironflow-omphalos](https://github.com/dapp-it/ironflow-omphalos): one licence, open poms, the file registry, and human
  dignity first.

The artifact is `de.dappit:iron-common-document-shapes`; its test-jar has the type `test-jar`. The Java package is
`de.dappit.iron.documents`. Jackson 3 is a provided dependency: your build brings it.

## What it is not

- Not a proof that a document is clean: the rules find shapes. A plain word used as a password is not found. A letter of another
  alphabet that looks like a Latin one is not read as that letter.
- Not a reader of texts inside texts: a string that is itself a JSON text with escapes is read as it is written. Parse it and judge its
  tree too.
- Not a guesser: a password in a URL is found as a URL writes it, with `/`, `?` and `#` as `%2F`, `%3F` and `%23`. A key
  shorter than 32 characters without a known prefix (so also a longer one that a dot, an equals sign or a blank cuts into shorter pieces), a
  key with a slash in it beside other characters of its run, and 32 small letters and digits whose digits stand in fewer than three places
  (a word and a number are written so) are not found. Words after `Basic` or `Bearer` without the header's name, and after another scheme
  behind the header's name, are prose and not credentials when each is a word of one closed list (`proseWords` in the vectors:
  authentication, configuration, information and the like), in small letters, in capitals or with one capital first, alone or joined
  by hyphens. After `Authorization` and `Basic` or `Bearer` every run is credentials.
  A password that is one sign repeated (`******`), and a password written as a reference (`${…}`, `{{ … }}`) with nothing
  but a quote or a closing bracket after it, are taken for a mask and a reference.
- Not free of false alarms: a git commit, a SHA-256 digest or any other public id of 32 hex characters looks like a key and is found. So is
  a URL with a user and no password, such as a git remote `ssh://git@host/…`, and a long name or path in mixed case that holds a
  digit, such as `getCustomerOrdersByRegionAndQuarter2024Handler`.
- Not a search for personal data: a name, an address or a telephone number is no finding.
- Not a gate: it finds the places, and the program that calls it decides what follows from them.
- Not a redactor and not a store: it changes nothing and keeps nothing.
- Not a copy of Iron-Flow's history: this repository starts from one snapshot of its files.
- No secret, key or credential is kept here, and no workflow publishes to a public transparency log.
- Nothing in this repository is called secure, certified or compliant.

## Build and test

You need JDK 25 (the workflows use Eclipse Temurin) and Maven 3.10.0 or later, which the open parent requires.

```bash
(cd ../ironflow-omphalos && mvn -B -ntp install)
mvn -B -ntp verify
```

The library builds on the open parent `de.dappit:iron-open-parent` 2.1.1 of ironflow-omphalos. Its pom names no
registry for the parent, so Maven reads it from your local repository: the first command installs it there, from a
clone of ironflow-omphalos beside this one.

On GitHub, the `tests` workflow runs the same through the reusable workflow of ironflow-omphalos, named by one commit of
it, which first builds the open parent and the guards from that same commit, so no registry is asked for them. A run
that executed fewer tests than the floor in `.github/workflows/ci.yml` is red, even when Maven
reports success. Human dignity's scan runs in the same workflow, from omphalos too. Every action a workflow uses is
pinned to one commit, and the workflow token can only read. GitHub's updater proposes the next commit of each action every week
([.github/dependabot.yml](.github/dependabot.yml)); the pin of omphalos and the parent's version move together, by hand. CodeQL runs through GitHub's default setup, on every push
to the default branch and on every pull request; no workflow file of this repository holds it.

The `scans` workflow runs the three scanners of `.github/scanners/`, and each tests itself before it scans. The same by hand, in the
folder of this repository (the local secret values, the private words and the sealed texts lie on a maintainer's machine only; the
pre-push hook in `.githooks/` scans with them):

```bash
WQ_SCAN_CI=1 WQ_SCAN_RANGE=HEAD bash .github/scanners/secret-scan.sh
node --test .github/scanners/third-party-texts.test.mjs
python3 -I .github/scanners/sealed-scan.py selftest
```

A scan without a range, or outside CI without the folder of the local secret values, ends with 2 and names what to set. The secret scan
reads its two lists of excuses at the base of a range, so no commit excuses its own hit.

No workflow publishes the library yet: the pom names no `distributionManagement` until a release job exists.

Releases follow semantic versioning. A version is released when its signed tag `v<version>` is in this repository.
[CHANGELOG.md](CHANGELOG.md) says what each one brings.

## Licence

Apache License 2.0. The full text is in [LICENSE](LICENSE) and the notices are in [NOTICE](NOTICE).

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through GitHub's private vulnerability
reporting, as [SECURITY.md](SECURITY.md) describes.

## Contributing

Changes reach the default branch only through a pull request. Its ruleset, as read on 2027-01-02, requires:

- four green checks: `tests / verify`, `dignity / scan`, `scans`, and CodeQL's code scanning without an error and without
  a security alert of the level high or above;
- a branch that is up to date with the default branch, and every review thread resolved.

No approving review is required, and no code owner's review: [.github/CODEOWNERS](.github/CODEOWNERS) names the
maintainers' team, and GitHub asks it for a review. The ruleset forbids force-pushing and deleting the default branch.
The organisation's administrators can bypass the ruleset.

Release tags (`v*`) have a ruleset of their own: a tag must be signed, and nobody creates, moves or deletes one while
that ruleset stands as it is. It has no bypass, so a release begins with a change of that ruleset.

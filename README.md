# ironflow-lynceus

[![tests](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/ci.yml)
[![scans](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/scans.yml/badge.svg?branch=main)](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/scans.yml)
<!-- With codeql.yml in the repository, once code scanning is available to it:
[![codeql](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/dapp-it/ironflow-lynceus/actions/workflows/codeql.yml)
-->

Lynceus saw through anything. This library finds a secret in a document by its shape. It reads a JSON document (Jackson's
`JsonNode`), and each finding names the place and the rule, never the value: not in a message or a `toString`, and it
writes no log. The JDK and Jackson alone, no Spring.

**Who it is for:** Java developers who take in JSON documents and want to find a password or a key in them before they
store, log or send them.

## An example

Look for secrets in one document. The classes of this library are in `de.dappit.iron.documents`:

```java
JsonNode document = JsonMapper.builder().build().readTree("""
        {"name": "orders", "database": "postgres://app:changeme@db/orders"}
        """);

List<DocumentIssue> secrets = SecretShapes.issues(document);
```

`secrets` holds one finding, at `/database`. A finding says where and by which rule, and never repeats the value.

## How to add it

**Your own program must run on Java 25** or later. The library's classes are built for it, and an older Java refuses to load them.

```xml
<dependency>
    <groupId>de.dappit</groupId>
    <artifactId>iron-common-document-shapes</artifactId>
    <version>2.1.0</version>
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

- **`SecretShapes`**: a member's name or a string shaped like a credential, by seven closed rules in one order: a PEM private
  key, a JSON Web Token, a known token prefix, a user and password in a URL, an `Authorization` header, a password in a
  connection string, and a long run of high entropy, whole or between two slashes. Every rule reads a text as it is
  written and without the signs nobody sees (a zero-width space, a soft hyphen, a mark of direction and the others of a closed
  list), and each of the two once more with its full-width letters, digits and signs as ASCII. What one of the four shows is
  found. There is no override: a false positive is fixed by rewording. A value that cannot be read as text is a finding of its
  own, never "clean".
- **`DocumentIssue`** and **`JsonPointers`**: a finding on a document (code, RFC 6901 pointer, sentence) and the one builder of its
  pointer.
- **Its test-jar**, with `vectors/secret-shape-vectors.json`: every rule's hits and near misses and the closed list of the unseen
  signs, so that the same rules written in another language replay the same file. Every value in it, and in the tests, is
  invented, reserved or published as an example; none opens anything or belongs to anybody. With the tests run the guards of
  [ironflow-omphalos](https://github.com/dapp-it/ironflow-omphalos): one licence, open poms, the file registry, and human
  dignity first.

The artifact is `de.dappit:iron-common-document-shapes`; its test-jar has the type `test-jar`. The Java package is
`de.dappit.iron.documents`. Jackson 3 is a provided dependency: your build brings it.

## What it is not

- Not a proof that a document is clean: the rules find shapes. A plain word used as a password is not found. A letter of another
  alphabet that looks like a Latin one is not read as that letter.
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
pinned to one commit, and the workflow token can only read. CodeQL comes in when code scanning is available to this
repository.

No workflow publishes the library yet: the pom names no `distributionManagement` until a release job exists.

Releases follow semantic versioning. A version is released when its signed tag `v<version>` is in this repository.
[CHANGELOG.md](CHANGELOG.md) says what each one brings.

## Licence

Apache License 2.0. The full text is in [LICENSE](LICENSE) and the notices are in [NOTICE](NOTICE).

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through GitHub's private vulnerability
reporting, as [SECURITY.md](SECURITY.md) describes.

## Contributing

Changes reach the default branch only through a pull request with an approving review and green required checks (a code
owner's review once the maintainers' team is named); nobody force-pushes it or deletes it. Release tags are signed.

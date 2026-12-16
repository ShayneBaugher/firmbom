# and3 fixtures (round 3, lane u3/android)

All names are invented (Acme). Built in WSL (Debian, `apksigner` 33 from the distro archive, OpenJDK `keytool`);
scripts are not kept in the repository, the commands are:

* `acme_rsa_v2v3.apk`, `acme_ec_v3.apk`: a 3-member zip made with `zip -0 -X` (members `AndroidManifest.xml` (12 bytes
  of text, not real binary XML), `classes.dex` (8 bytes), `res.txt` (a line repeated 40 times)), signed with
  `apksigner sign --min-sdk-version 24 --v1-signing-enabled false` and
  * RSA-2048 key (`keytool -genkeypair -keyalg RSA -keysize 2048 -dname "CN=Acme Test,O=Acme"`),
    `--v2-signing-enabled true --v3-signing-enabled true`;
  * EC P-256 key (`-keyalg EC -groupname secp256r1 -dname "CN=Acme EC,O=Acme"`), `--v2-signing-enabled false
    --v3-signing-enabled true`.

  The signing keys exist only for these test files.

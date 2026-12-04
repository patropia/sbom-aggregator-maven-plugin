# Deployment Guide

This guide explains how to deploy the SBOM Aggregator Maven Plugin to Maven Central.

## Prerequisites

1. **Sonatype Central Portal Account**
   - Create an account at https://central.sonatype.com/
   - Verify ownership of the `nl.patropia` namespace
     (see https://central.sonatype.org/publish/publish-portal-maven/)
   - Generate a user token (Account → Generate User Token); the generated
     username/password pair is used as the Maven server credentials

2. **GPG Key for Signing**
   ```bash
   # Generate a GPG key
   gpg --gen-key
   
   # List keys to get the key ID
   gpg --list-keys
   
   # Export the public key to a keyserver
   gpg --keyserver keyserver.ubuntu.com --send-keys YOUR_KEY_ID
   
   # Export private key for GitHub Actions
   gpg --armor --export-secret-keys YOUR_KEY_ID
   ```

3. **GitHub Secrets**
   
   Configure the following secrets in your GitHub repository (Settings → Secrets and variables → Actions):
   
   - `CENTRAL_TOKEN_USERNAME`: Central Portal user token username
   - `CENTRAL_TOKEN_PASSWORD`: Central Portal user token password
   - `GPG_PRIVATE_KEY`: ASCII-armored GPG private key
   - `GPG_PASSPHRASE`: Passphrase for your GPG key

4. **GitHub Pages (one-time, for the documentation site)**

   The `Docs` workflow (`.github/workflows/docs.yml`) publishes the Maven site (goal reference,
   examples and API documentation) to https://patropia.github.io/sbom-aggregator-maven-plugin/.
   A repository admin must enable this once: Settings → Pages → Build and deployment →
   Source: **GitHub Actions**. Until then the deploy job of the `Docs` workflow fails.

## Release Process

### 1. Prepare the Release

Update version numbers and ensure all tests pass:

```bash
# Run all tests
mvn clean verify -Prun-its

# Update CHANGELOG.md with release notes
# Update version in README.md examples
```

### 2. Create and Push a Release Tag

```bash
# Create a tag for the release
git tag -a v1.3.0 -m "Release version 1.3.0"

# Push the tag to GitHub
git push origin v1.3.0
```

### 3. Automated Deployment

The GitHub Actions workflow will automatically:
1. Build and test the project
2. Sign artifacts with GPG
3. Deploy to Maven Central staging repository
4. Automatically release to Maven Central
5. Create a GitHub release with release notes

In parallel, the `Docs` workflow builds the Maven site for the same tag (with the release
version, not the SNAPSHOT) and publishes it to GitHub Pages. The API documentation also
appears on [javadoc.io](https://javadoc.io/doc/nl.patropia.maven.plugin/sbom-aggregator-maven-plugin)
once the javadoc jar has synced to Maven Central.

#### Republishing the documentation

To republish the site of an existing release (for example after a failed Pages deploy), run the
`Docs` workflow by hand (Actions → Docs → Run workflow) and enter the release tag, e.g. `v1.5.0`.
The workflow only accepts tags of the form `vX.Y.Z` and always builds from that tag, so a manual
run can never publish snapshot documentation.

### 4. Verify Deployment

After the workflow completes:

1. Check Maven Central (may take 10-30 minutes to sync):
   - https://search.maven.org/search?q=g:nl.patropia.maven.plugin

2. Verify the GitHub release:
   - https://github.com/patropia/sbom-aggregator-maven-plugin/releases

3. Verify the documentation site shows the new version:
   - https://patropia.github.io/sbom-aggregator-maven-plugin/

## Manual Deployment (Alternative)

If you need to deploy manually:

### 1. Configure Maven Settings

Create or update `~/.m2/settings.xml`:

```xml
<settings>
  <servers>
    <server>
      <id>central</id>
      <username>YOUR_CENTRAL_TOKEN_USERNAME</username>
      <password>YOUR_CENTRAL_TOKEN_PASSWORD</password>
    </server>
  </servers>
  
  <profiles>
    <profile>
      <id>central</id>
      <activation>
        <activeByDefault>true</activeByDefault>
      </activation>
      <properties>
        <gpg.executable>gpg</gpg.executable>
        <gpg.passphrase>YOUR_GPG_PASSPHRASE</gpg.passphrase>
      </properties>
    </profile>
  </profiles>
</settings>
```

### 2. Deploy to Maven Central

```bash
# Update version to release version
mvn versions:set -DnewVersion=1.3.0

# Deploy to Maven Central
mvn clean deploy -P release

# The central-publishing-maven-plugin uploads the bundle to the Central Portal;
# with autoPublish=true it is released automatically. Track the deployment at
# https://central.sonatype.com/publishing/deployments
```

### 3. Create GitHub Release

```bash
# Create and push tag
git tag -a v1.3.0 -m "Release version 1.3.0"
git push origin v1.3.0

# Create release via GitHub UI or CLI
gh release create v1.3.0 --title "Release 1.3.0" --notes "See CHANGELOG.md"
```

## Post-Release

1. **Update to Next Development Version**
   ```bash
   mvn versions:set -DnewVersion=1.1.1-SNAPSHOT
   git add pom.xml
   git commit -m "chore: bump version to 1.1.1-SNAPSHOT"
   git push origin main
   ```

2. **Announce the Release**
   - Update project website/documentation
   - Post on social media or relevant forums
   - Notify users via mailing list or discussions

3. **Monitor Issues**
   - Watch for bug reports or questions
   - Respond to GitHub issues promptly

## Troubleshooting

### GPG Signing Fails

```bash
# Ensure GPG agent is running
gpgconf --kill gpg-agent
gpgconf --launch gpg-agent

# Test signing
echo "test" | gpg --clearsign
```

### Deployment Hangs

- Check the deployment status at https://central.sonatype.com/publishing/deployments
- Look for validation errors reported for the deployment
- Ensure all required metadata is present (POM, sources, javadoc)

### Maven Central Sync Delay

- Initial sync can take 10-30 minutes
- Full propagation to all mirrors can take 2-4 hours
- Check status: https://repo1.maven.org/maven2/nl/patropia/maven/plugin/sbom-aggregator-maven-plugin/

## Resources

- [Publishing to the Central Portal with Maven](https://central.sonatype.org/publish/publish-portal-maven/)
- [Central Portal deployments](https://central.sonatype.com/publishing/deployments)
- [Maven GPG Plugin](https://maven.apache.org/plugins/maven-gpg-plugin/)

import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const tools = path.join(process.env.RUNNER_TEMP, "release-please");
const require = createRequire(path.join(tools, "package.json"));
const core = require("@actions/core");
const { GitHub, Manifest } = require("release-please");
const policy = await import(pathToFileURL(path.join(tools, "policy/index.mjs")));

async function run() {
  const [owner, repo] = process.env.GITHUB_REPOSITORY.split("/");
  const github = await GitHub.create({ owner, repo, token: process.env.GH_TOKEN });
  const branch = github.repository.defaultBranch;
  const username = `${process.env.RELEASER_APP_SLUG}[bot]`;
  const { data: bot } = await github.getGitHubApi().octokit.rest.users.getByUsername({ username });
  if (bot.type !== "Bot" || bot.login !== username || !Number.isSafeInteger(bot.id) || bot.id <= 0) {
    throw new Error("The release signer must be the GitHub App bot that owns the installation token.");
  }
  const signoff = `${bot.login} <${bot.id}+${bot.login}@users.noreply.github.com>`;
  const manifestFile = ".github/release-please-manifest.json";

  const snapshots = new Map([policy.CONFIG_FILE, manifestFile].map(file => [file, fs.readFileSync(file, "utf8")]));

  // Verify the exact bytes Release Please parses, including when it reloads the manifest.
  const scm = Object.create(github);
  scm.getFileJson = async (file, ref) => {
    if (!snapshots.has(file) || ref !== branch) return github.getFileJson(file, ref);
    const { parsedContent } = await github.getFileContentsOnBranch(file, ref);
    if (parsedContent !== snapshots.get(file)) {
      throw new Error(`${file} changed on the release branch. Run the workflow again from its current head.`);
    }
    const data = JSON.parse(parsedContent);
    if (file === policy.CONFIG_FILE) {
      const effective = { ...data, signoff };
      policy.validateReleaseDefaults(effective);
      policy.validateInitialVersion(effective);
      policy.validateSignoff(effective);
    }
    return data;
  };
  const loadManifest = () => Manifest.fromManifest(scm, branch, policy.CONFIG_FILE, manifestFile, { signoff });

  const releases = await (await loadManifest()).createReleases();
  const release = releases.find(entry => entry && (entry.path || ".") === ".");
  core.setOutput("releases_created", Boolean(release));
  if (release) core.setOutput("tag_name", release.tagName);
  await (await loadManifest()).createPullRequests();
}

run().catch(error => core.setFailed(error.message));

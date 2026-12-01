// Package labeler reads the steps of a repository that run actions/labeler
// on the pull request of an attacker with a token other than the
// GITHUB_TOKEN, and the labels each step lets the attacker get. A label
// added with such a token starts the runs on labeled
// (https://github.com/github/docs/blob/481d4e35beb53953e277d0b11ba4a18f8c8ade4f/content/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow.md),
// so an approval by that label approves nothing that a person read.
//
// The configuration is read as the labeler reads it, release by release:
// https://github.com/actions/labeler/blob/bf12e9b00b37c5c0ca2b87b79b2daf7891dbda13/src/api/get-label-configs.ts
// (v7.0.0),
// https://github.com/actions/labeler/blob/ac9175f8a1f3625fd0d4fb234536d26811351594/src/labeler.ts
// (v4.3.0) and
// https://github.com/actions/labeler/blob/5f867a63be70efff62b767459b009290364495eb/src/main.ts
// (2.2.0).
//
// A step of actions/labeler whose if is true only after a failure (such as
// failure()) runs only when the job has failed before it. In a job with no
// container and no services, where every step before it has a
// continue-on-error written as true and no step of the job, before or
// after it, runs an action that may have a pre step (PreStep: a pre or a
// pre-entrypoint in its action.yml, or an action.yml not known; the runner
// runs every pre step before the steps of the job), the job is still a success when the runner reads
// that if, so the step does not run and adds no label; elsewhere it may
// not run (Step.MayNotRun).
//
// A step that runs the code of the attacker fails the job where a step
// that waits for it ends; a background step that a cancel step stops
// before the wait fails the job only when it fails before the cancellation
// takes effect
// (https://github.com/actions/runner/blob/397b032cbf865e9c3ddfab89d533ec19325e1273/src/Runner.Worker/BackgroundStepCoordinator.cs,
// lines 117 to 121), so a step of actions/labeler that runs after such a
// failure stays MayNotRun. A command that a wrapper runs as another user
// (sudo -u, su <user> -c) cannot stop the shell of the step, so it fails
// the step only where errexit holds for it (shell.Errexits) or where the
// script may pass its exit code on (|| exit 1, $?, the last command).
package labeler

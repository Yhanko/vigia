package deploy_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type ghWorkflow struct {
	Jobs map[string]ghJob `yaml:"jobs"`
}

type ghJob struct {
	If             string   `yaml:"if"`
	Needs          any      `yaml:"needs"`
	TimeoutMinutes int      `yaml:"timeout-minutes"`
	Steps          []ghStep `yaml:"steps"`
}

type ghStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

// TestDeployWorkflowInvariants verifies CTO #81, #90 and #91 wiring in
// .github/workflows/deploy.yml (the underlying scripts themselves are tested
// behaviorally in TestDeployCIScriptsBehavior and TestDeployScriptBehavior).
func TestDeployWorkflowInvariants(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/deploy.yml")
	if err != nil {
		t.Fatalf("read deploy.yml: %v", err)
	}
	var wf ghWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse deploy.yml: %v", err)
	}

	// 1. No untrusted ${{ github.event.inputs.* }} inside any run: script.
	for jobName, job := range wf.Jobs {
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "github.event.inputs") {
				t.Errorf("job %q step %q interpolates github.event.inputs directly in run: (must pass via env:)", jobName, step.Name)
			}
		}
	}

	// 2. prepare job waits up to 35 min via scripts/ci/wait-ci-green.sh with timeout-minutes >= 40.
	prepJob, ok := wf.Jobs["prepare"]
	if !ok {
		t.Fatal("deploy.yml missing prepare job")
	}
	if prepJob.TimeoutMinutes < 40 {
		t.Errorf("prepare timeout-minutes = %d, want >= 40 to cover 35 min CI wait (CTO #91)", prepJob.TimeoutMinutes)
	}
	callsWaitCI := false
	for _, step := range prepJob.Steps {
		if strings.Contains(step.Run, "scripts/ci/wait-ci-green.sh") {
			callsWaitCI = true
		}
	}
	if !callsWaitCI {
		t.Error("prepare job must invoke scripts/ci/wait-ci-green.sh")
	}

	// 3. build-images restricted to staging, checks out target SHA and calls build-or-reuse-images.sh.
	buildJob, ok := wf.Jobs["build-images"]
	if !ok {
		t.Fatal("deploy.yml missing build-images job")
	}
	if !strings.Contains(buildJob.If, "staging") {
		t.Errorf("build-images job condition %q must restrict builds to staging", buildJob.If)
	}
	checkedOutTargetSHA := false
	callsBuildOrReuse := false
	for _, step := range buildJob.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") && strings.Contains(step.With["ref"], "sha") {
			checkedOutTargetSHA = true
		}
		if strings.Contains(step.Run, "scripts/ci/build-or-reuse-images.sh") {
			callsBuildOrReuse = true
		}
	}
	if !checkedOutTargetSHA {
		t.Error("build-images must checkout the requested target SHA via with.ref")
	}
	if !callsBuildOrReuse {
		t.Error("build-images must invoke scripts/ci/build-or-reuse-images.sh")
	}

	// 4. promote-images invokes scripts/ci/promote-images.sh without rebuilding.
	promoteJob, ok := wf.Jobs["promote-images"]
	if !ok {
		t.Fatal("deploy.yml missing promote-images job")
	}
	callsPromote := false
	for _, step := range promoteJob.Steps {
		if strings.Contains(step.Run, "docker buildx build") || strings.Contains(step.Run, "docker build ") {
			t.Errorf("promote-images step %q must NEVER rebuild images", step.Name)
		}
		if strings.Contains(step.Run, "scripts/ci/promote-images.sh") {
			callsPromote = true
		}
	}
	if !callsPromote {
		t.Error("promote-images must invoke scripts/ci/promote-images.sh")
	}

	// 5. deploy job syncs configs into releases/<sha>, validates inputs, and marks
	// staging-ok ONLY when deploy actually ran (configured == 'true' && staging && deploy).
	deployJob, ok := wf.Jobs["deploy"]
	if !ok {
		t.Fatal("deploy.yml missing deploy job")
	}
	var deployScripts strings.Builder
	deployCheckedOutSHA := false
	marksStagingGuarded := false
	for _, step := range deployJob.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") && strings.Contains(step.With["ref"], "sha") {
			deployCheckedOutSHA = true
		}
		if strings.Contains(step.Run, "scripts/ci/mark-staging-verified.sh") {
			if strings.Contains(step.If, "steps.check.outputs.configured == 'true'") &&
				strings.Contains(step.If, "staging") &&
				strings.Contains(step.If, "deploy") {
				marksStagingGuarded = true
			}
		}
		deployScripts.WriteString(step.Run)
		deployScripts.WriteString("\n")
	}
	if !deployCheckedOutSHA {
		t.Error("deploy job must checkout the target SHA")
	}
	if !marksStagingGuarded {
		t.Error("deploy job must mark staging verified ONLY when configured == 'true', environment == 'staging', and action == 'deploy' (CTO #91)")
	}
	ds := deployScripts.String()
	for _, needle := range []string{
		"scripts/ci/release-files.sh pack-config",
		"scripts/ci/release-files.sh pack-scripts",
		"releases/${TARGET_SHA}",
		"scripts/deploy.sh",
		"scripts/smoke-test.sh",
		"^[0-9a-f]{40}$",
	} {
		if !strings.Contains(ds, needle) {
			t.Errorf("deploy job missing required sync/validation element %q", needle)
		}
	}

	// 6. CTO #92: single source of truth scripts/ci/release-files.sh must include
	// every non-secret file mounted by compose.yaml / compose.prod.yaml (including redis.conf)
	// and never include secrets/ or .env.
	out, err := exec.Command("bash", "../../scripts/ci/release-files.sh", "config").CombinedOutput()
	if err != nil {
		t.Fatalf("release-files.sh config failed: %v\n%s", err, string(out))
	}
	cfgList := string(out)
	for _, required := range []string{
		"compose.yaml",
		"compose.prod.yaml",
		"infrastructure/docker/caddy/Caddyfile",
		"infrastructure/docker/redis/redis.conf",
	} {
		if !strings.Contains(cfgList, required) {
			t.Errorf("scripts/ci/release-files.sh config missing required file %q:\n%s", required, cfgList)
		}
	}
	if strings.Contains(cfgList, "secrets/") || strings.Contains(cfgList, ".env") {
		t.Errorf("scripts/ci/release-files.sh config must NEVER include secrets or .env:\n%s", cfgList)
	}
}

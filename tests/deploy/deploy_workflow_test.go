package deploy_test

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type ghWorkflow struct {
	Jobs map[string]ghJob `yaml:"jobs"`
}

type ghJob struct {
	If    string   `yaml:"if"`
	Needs any      `yaml:"needs"`
	Steps []ghStep `yaml:"steps"`
}

type ghStep struct {
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

// TestDeployWorkflowInvariants verifies CTO #81 on .github/workflows/deploy.yml:
//   - No direct ${{ github.event.inputs.* }} interpolation inside run: shell scripts (all via env:);
//   - Checkout explicitly checks out the requested target SHA (ref: ...);
//   - Verifies green CI on the target SHA before building/promoting/deploying;
//   - Refuses to overwrite an existing immutable tag in GHCR;
//   - Main/production promotes the exact staging image by digest (no rebuild);
//   - Syncs compose.yaml, compose.prod.yaml, Caddyfile, deploy.sh and smoke-test.sh of that SHA to the server;
//   - Validates action and SHA inputs strictly before SSH, including on rollback.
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

	// 2. Build job checks out the exact target SHA and refuses to overwrite an existing tag.
	buildJob, ok := wf.Jobs["build-images"]
	if !ok {
		t.Fatal("deploy.yml missing build-images job")
	}
	if !strings.Contains(buildJob.If, "staging") {
		t.Errorf("build-images job condition %q must restrict builds to staging (main must promote without rebuild)", buildJob.If)
	}
	checkedOutTargetSHA := false
	checksExistingTag := false
	for _, step := range buildJob.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") && strings.Contains(step.With["ref"], "sha") {
			checkedOutTargetSHA = true
		}
		if strings.Contains(step.Run, "imagetools inspect") {
			checksExistingTag = true
		}
	}
	if !checkedOutTargetSHA {
		t.Error("build-images must checkout the requested target SHA via with.ref")
	}
	if !checksExistingTag {
		t.Error("build-images must inspect existing tags and refuse to overwrite an existing SHA tag")
	}

	// 3. Separate promote-images job for main/production that promotes by digest without docker buildx build.
	promoteJob, ok := wf.Jobs["promote-images"]
	if !ok {
		t.Fatal("deploy.yml missing promote-images job for main/production promotion by digest")
	}
	promotesByDigest := false
	promoteChecksExistingTag := false
	for _, step := range promoteJob.Steps {
		if strings.Contains(step.Run, "docker buildx build") || strings.Contains(step.Run, "docker build ") {
			t.Errorf("promote-images step %q must NEVER rebuild images", step.Name)
		}
		if strings.Contains(step.Run, "imagetools create") && strings.Contains(step.Run, "@") {
			promotesByDigest = true
		}
		if strings.Contains(step.Run, "imagetools inspect") {
			promoteChecksExistingTag = true
		}
	}
	if !promotesByDigest {
		t.Error("promote-images must promote staging images by immutable @sha256 digest using imagetools create")
	}
	if !promoteChecksExistingTag {
		t.Error("promote-images must check whether the target promotion tag already exists before creating")
	}

	// 4. CI green gate on target SHA.
	full := string(raw)
	if !strings.Contains(full, "actions/workflows/ci.yml/runs") {
		t.Error("deploy.yml must verify green CI status on the target SHA via GitHub API")
	}

	// 5. Deploy job syncs compose.yaml, compose.prod.yaml, Caddyfile, deploy.sh and smoke-test.sh
	// and validates ACTION & TARGET_SHA before SSH (including rollback).
	deployJob, ok := wf.Jobs["deploy"]
	if !ok {
		t.Fatal("deploy.yml missing deploy job")
	}
	var deployScripts strings.Builder
	deployCheckedOutSHA := false
	for _, step := range deployJob.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") && strings.Contains(step.With["ref"], "sha") {
			deployCheckedOutSHA = true
		}
		deployScripts.WriteString(step.Run)
		deployScripts.WriteString("\n")
	}
	if !deployCheckedOutSHA {
		t.Error("deploy job must checkout the target SHA so configs/scripts match the deployed release")
	}
	ds := deployScripts.String()
	for _, synced := range []string{
		"compose.yaml",
		"compose.prod.yaml",
		"infrastructure/docker/caddy/Caddyfile",
		"scripts/deploy.sh",
		"scripts/smoke-test.sh",
	} {
		if !strings.Contains(ds, synced) {
			t.Errorf("deploy job must sync %q of the target SHA to the server", synced)
		}
	}
	if !strings.Contains(ds, "^[0-9a-f]{40}$") {
		t.Error("deploy job must validate TARGET_SHA against ^[0-9a-f]{40}$ before SSH (including rollback)")
	}
}

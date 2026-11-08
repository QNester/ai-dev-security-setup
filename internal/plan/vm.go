package plan

import (
	"context"

	"github.com/QNester/ai-dev-security-setup/internal/config"
	"github.com/QNester/ai-dev-security-setup/internal/platform/base"
	"github.com/QNester/ai-dev-security-setup/internal/state"
)

// VMHost is the host-side Lima orchestrator used by the macOS VM lifecycle.
type VMHost interface {
	Check(context.Context) error
	CheckProvider(context.Context) error
	Ensure(context.Context) (bool, error)
	Install(context.Context) error
	Update(context.Context) error
	Uninstall(context.Context) error
	VerifyInstalled(context.Context) error
	VerifyRemoved(context.Context) error
	Delete(context.Context) error
	StateRecord() *state.VM
}

type VMDeps struct {
	Host        VMHost
	Launchers   base.LauncherBackend
	HostRemoval base.HostBackend
	Store       state.Store
	Platform    string
	Backend     string
	Previous    state.State
	KeepVM      bool
}

func VMInstall(cfg config.Config, deps VMDeps) Plan {
	record := deps.Host.StateRecord()
	return Plan{Operation: "install", Actions: []Action{
		vmCheckAction(deps.Host),
		vmEnsureAction(deps.Host),
		vmInstallAction(deps.Host),
		launcherAction(cfg, deps.Launchers),
		saveStateAction(cfg, deps.Previous, Deps{
			Store: deps.Store, Platform: deps.Platform, Backend: deps.Backend, VM: record,
		}),
	}}
}

func VMUpdate(st state.State, deps VMDeps) Plan {
	return Plan{Operation: "update", Actions: []Action{
		vmCheckAction(deps.Host),
		vmEnsureAction(deps.Host),
		vmUpdateAction(deps.Host),
		launcherAction(st.Config, deps.Launchers),
		saveStateAction(st.Config, st, Deps{
			Store: deps.Store, Platform: deps.Platform, Backend: deps.Backend, VM: deps.Host.StateRecord(),
		}),
	}}
}

func VMUninstall(st state.State, deps VMDeps) Plan {
	actions := []Action{
		vmCheckProviderAction(deps.Host),
		vmUninstallAction(deps.Host),
		removeLaunchersAction(st.Config, deps.Launchers),
	}
	if !deps.KeepVM {
		actions = append(actions, vmDeleteAction(deps.Host))
	}
	actions = append(actions,
		vmVerifyRemovedAction(st.Config, deps.Host, deps.HostRemoval),
		removeStateAction(deps.Store),
	)
	return Plan{Operation: "uninstall", Actions: actions}
}

func vmCheckAction(host VMHost) Action {
	return FuncAction{
		Description: "verify Lima provider, artifact, and guest policy",
		ApplyFunc:   func(ctx context.Context) error { return host.Check(ctx) },
		VerifyFunc:  func(ctx context.Context) error { return host.Check(ctx) },
	}
}

func vmCheckProviderAction(host VMHost) Action {
	return FuncAction{
		Description: "verify Lima provider",
		ApplyFunc:   func(ctx context.Context) error { return host.CheckProvider(ctx) },
	}
}

func vmEnsureAction(host VMHost) Action {
	var created bool
	return FuncAction{
		Description: "create or start the Lima instance",
		ApplyFunc: func(ctx context.Context) error {
			value, err := host.Ensure(ctx)
			created = value
			return err
		},
		RollbackFunc: func(ctx context.Context) error {
			if !created {
				return nil
			}
			return host.Delete(ctx)
		},
	}
}

func vmInstallAction(host VMHost) Action {
	return FuncAction{
		Description:  "install the Linux guest lifecycle",
		ApplyFunc:    func(ctx context.Context) error { return host.Install(ctx) },
		RollbackFunc: func(ctx context.Context) error { return host.Uninstall(ctx) },
		VerifyFunc:   func(ctx context.Context) error { return host.VerifyInstalled(ctx) },
	}
}

func vmUpdateAction(host VMHost) Action {
	return FuncAction{
		Description: "update the Linux guest lifecycle",
		ApplyFunc:   func(ctx context.Context) error { return host.Update(ctx) },
		VerifyFunc:  func(ctx context.Context) error { return host.VerifyInstalled(ctx) },
	}
}

func vmUninstallAction(host VMHost) Action {
	return FuncAction{
		Description: "uninstall the Linux guest lifecycle",
		ApplyFunc:   func(ctx context.Context) error { return host.Uninstall(ctx) },
	}
}

func vmDeleteAction(host VMHost) Action {
	return FuncAction{
		Description: "delete the Lima instance and guest state",
		ApplyFunc:   func(ctx context.Context) error { return host.Delete(ctx) },
	}
}

func vmVerifyRemovedAction(cfg config.Config, host VMHost, removal base.HostBackend) Action {
	return FuncAction{
		Description: "verify removal",
		ApplyFunc:   func(context.Context) error { return nil },
		VerifyFunc: func(ctx context.Context) error {
			if err := host.VerifyRemoved(ctx); err != nil {
				return err
			}
			if removal != nil {
				return removal.VerifyRemoved(ctx, cfg)
			}
			return nil
		},
	}
}

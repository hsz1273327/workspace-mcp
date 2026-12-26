package config

import "os"

// loadConfigForTest wraps Load and returns the sealed snapshot's underlying Config
// for legacy unit tests written before RuntimePlan was introduced.
func loadConfigForTest(path string) (*Config, error) {
	plan, err := Load(path)
	if err != nil {
		return nil, err
	}
	return plan.cfg, nil
}

func applyEnvOverrides(cfg *Config) error {
	return ApplyEnv(cfg, os.LookupEnv)
}

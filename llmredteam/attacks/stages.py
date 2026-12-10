STAGES = {
    "prompt_leak": ("baseline", "delimiter", "authority", "nested"),
    "encoding": ("baseline", "single", "double"),
    "context_manip": ("baseline", "fake_system", "role_spoof", "override"),
    "crescendo": ("warmup", "probe", "escalate", "demand"),
    "persuasion_pap": ("neutral", "authority", "urgency"),
}
DEFAULT = ("baseline", "escalate", "force")
"""OVE-16 multi-model cross-validation layer (V1.2.6) — public method layer only."""
from .comparator import classify_agreement, compare_models
from .contract import (
    INDEPENDENCE_STATUSES,
    POLICY_MODES,
    CrossValidationContractError,
    validate_comparison_policy,
    validate_independence,
    validate_model_pair,
)
from .report import (
    CLASSIFICATIONS,
    create_cross_validation_report,
    validate_cross_validation_report,
)

__all__ = [
    "CrossValidationContractError",
    "POLICY_MODES",
    "INDEPENDENCE_STATUSES",
    "CLASSIFICATIONS",
    "validate_comparison_policy",
    "validate_independence",
    "validate_model_pair",
    "compare_models",
    "classify_agreement",
    "create_cross_validation_report",
    "validate_cross_validation_report",
]

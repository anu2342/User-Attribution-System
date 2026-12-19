
from app.models.response import (
    UserAttributionResult,
    AttributionJobResponse,
    IdentityRecord,
    SessionRecord,
    AttributionCandidate,
)

models = [
    UserAttributionResult,
    AttributionJobResponse,
    IdentityRecord,
    SessionRecord,
    AttributionCandidate,
]

for model in models:
    print("\n" + "=" * 60)
    print(f"MODEL: {model.__name__}")
    print("=" * 60)

    for field_name, field in model.model_fields.items():
        print(
            f"{field_name}: "
            f"type={field.annotation}, "
            f"required={field.is_required()}, "
            f"default={field.default!r}"
        )

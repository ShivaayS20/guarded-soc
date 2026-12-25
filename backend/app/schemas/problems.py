from pydantic import ValidationError


def describe(error: ValidationError) -> str:
    """What is wrong with some input, for a model to correct. Does not repeat the input."""
    return "; ".join(
        f"{'.'.join(map(str, item['loc'])) or 'input'}: {item['msg']}"
        for item in error.errors()[:10]
    )[:1000]

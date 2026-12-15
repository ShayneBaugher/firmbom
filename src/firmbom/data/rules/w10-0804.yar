// firmbom YARA rules, 10x10 lane 0804: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0804_numpy {
  meta:
    name = "numpy"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "numpy:numpy"
    id = "yara:fb_l0804_numpy"
  strings:
    $mod = "numpy.core._multiarray_umath" ascii
    $s1  = "NumPy reserves the right to change the size of these structures" ascii
    $s2  = "Cannot convert a NumPy datetime value other than NaT with generic units" ascii
    $s3  = "_set_promotion_state() argument or NPY_PROMOTION_STATE must be a string." ascii
    $s4  = "PEP3118 dimensions do not satisfy 0 <= ndim <= NPY_MAXDIMS" ascii
    $s5  = "ArrayMethod must provide all input and output DTypes" ascii
  condition:
    $mod and 2 of ($s*)
}


rule fb_l0804_pydantic_core {
  meta:
    name = "pydantic-core"
    license = "MIT"
    origin = "open-source"
    cpe = "pydantic:pydantic-core"
    id = "yara:fb_l0804_pydantic_core"
  strings:
    $mod = "pydantic_core._pydantic_core" ascii
    $s1  = "PYDANTIC_ERRORS_OMIT_URL is deprecated, use PYDANTIC_ERRORS_INCLUDE_URL instead" ascii
    $s2  = "Pydantic: cause of loc: " ascii
    $s3  = "Uncaught `PydanticUseDefault` exception: the error was raised in a field validator" ascii
    $s4  = "Invalid `microseconds_precision`, must be one of" ascii
    $s5  = "https://errors.pydantic.dev/" ascii
  condition:
    $mod and 2 of ($s*)
}

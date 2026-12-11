// mlkem-native configuration (MLK_CONFIG_FILE, set by MlKem.c): ML-KEM-768 only, portable C code
// (no assembly backends), derandomized API only (ChaffVault supplies the randomness), every
// internal function static to this translation unit.
#ifndef CHAFF_MLKEM_CONFIG_H
#define CHAFF_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX chaff_mlkem
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

#endif

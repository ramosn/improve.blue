/* Preflight (build review finding 2): lexically "sanitizer/../emmintrin.h"
 * is src/emmintrin.h (empty), but the compiler opens src/sanitizer/ first,
 * fails, and finds the path in its own include directory, which has a
 * sanitizer/: the SSE2 intrinsics header, in the portable part. */
#include "sanitizer/../emmintrin.h"
int pqv_pf_decoy(int x);
int pqv_pf_decoy(int x)
{
    __m128i v = _mm_set1_epi32(x);
    return _mm_cvtsi128_si32(_mm_add_epi32(v, v));
}

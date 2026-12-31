#pragma once
#include <stddef.h>
void *malloc(size_t); void *calloc(size_t, size_t); void free(void *); void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *)); void qsort(void *, size_t, size_t, int (*)(const void *, const void *));

#ifndef BK383_PREALLOCATED_H
#define BK383_PREALLOCATED_H

#include "bk383.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The module provided by this header file is intended for settings in which it
 * is not possible or desirable to rely on dynamic memory allocation. It
 * provides functions for creating, cloning, and destroying bk383 context
 * objects in a contiguous fixed-size block of memory provided by the caller.
 *
 * Context objects created by functions in this module can be used like context
 * objects created by functions in bk383.h, except they must be destroyed using
 * bk383_context_preallocated_destroy instead of bk383_context_destroy.
 *
 * It is guaranteed that functions in this module will not call malloc or its
 * friends realloc, calloc, and free.
 */

/** Determine the memory size of a bk383 context object to be created in
 *  caller-provided memory.
 *
 *  Returns: the required size of the caller-provided memory block.
 *  In:      flags: which parts of the context to initialize.
 */
BK383_API size_t bk383_context_preallocated_size(
    unsigned int flags
) BK383_WARN_UNUSED_RESULT;

/** Create a bk383 context object in caller-provided memory.
 *
 *  Returns: pointer to newly created context object.
 *  In:      prealloc: pointer to a rewritable contiguous block of memory of
 *                     size at least bk383_context_preallocated_size(flags)
 *                     bytes, suitably aligned to hold an object of any type.
 *           flags:    which parts of the context to initialize.
 */
BK383_API bk383_context *bk383_context_preallocated_create(
    void *prealloc,
    unsigned int flags
) BK383_ARG_NONNULL(1) BK383_WARN_UNUSED_RESULT;

/** Determine the memory size of a bk383 context object to be copied into
 *  caller-provided memory.
 *
 *  Returns: the required size of the caller-provided memory block.
 *  In:      ctx: pointer to a context to copy (not bk383_context_static).
 */
BK383_API size_t bk383_context_preallocated_clone_size(
    const bk383_context *ctx
) BK383_ARG_NONNULL(1) BK383_WARN_UNUSED_RESULT;

/** Copy a bk383 context object into caller-provided memory.
 *
 *  Cloning bk383_context_static is not possible.
 *
 *  Returns: pointer to a newly created context object.
 *  Args:    ctx:      pointer to a context to copy (not bk383_context_static).
 *  In:      prealloc: pointer to a rewritable contiguous block of memory of
 *                     size at least bk383_context_preallocated_clone_size(ctx)
 *                     bytes, suitably aligned to hold an object of any type.
 */
BK383_API bk383_context *bk383_context_preallocated_clone(
    const bk383_context *ctx,
    void *prealloc
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_WARN_UNUSED_RESULT;

/** Destroy a bk383 context object that has been created in caller-provided
 *  memory.
 *
 *  The context pointer may not be used afterwards.
 *
 *  The context to destroy must have been created using
 *  bk383_context_preallocated_create or bk383_context_preallocated_clone.
 *  Passing a context created with bk383_context_create or bk383_context_clone
 *  results in undefined behavior; use bk383_context_destroy instead.
 *
 *  Args: ctx: pointer to a context to destroy, constructed using
 *             bk383_context_preallocated_create or
 *             bk383_context_preallocated_clone (not bk383_context_static).
 */
BK383_API void bk383_context_preallocated_destroy(
    bk383_context *ctx
) BK383_ARG_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif /* BK383_PREALLOCATED_H */

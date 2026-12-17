#ifndef BK511_PREALLOCATED_H
#define BK511_PREALLOCATED_H

#include "bk511.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The module provided by this header file is intended for settings in which it
 * is not possible or desirable to rely on dynamic memory allocation. It
 * provides functions for creating, cloning, and destroying bk511 context
 * objects in a contiguous fixed-size block of memory provided by the caller.
 *
 * Context objects created by functions in this module can be used like context
 * objects created by functions in bk511.h, except they must be destroyed using
 * bk511_context_preallocated_destroy instead of bk511_context_destroy.
 *
 * It is guaranteed that functions in this module will not call malloc or its
 * friends realloc, calloc, and free.
 */

/** Determine the memory size of a bk511 context object to be created in
 *  caller-provided memory.
 *
 *  Returns: the required size of the caller-provided memory block.
 *  In:      flags: which parts of the context to initialize.
 */
BK511_API size_t bk511_context_preallocated_size(
    unsigned int flags
) BK511_WARN_UNUSED_RESULT;

/** Create a bk511 context object in caller-provided memory.
 *
 *  The caller must provide a pointer to a rewritable contiguous block of
 *  memory of size at least bk511_context_preallocated_size(flags) bytes,
 *  suitably aligned to hold an object of any type.
 *
 *  The block of memory is exclusively owned by the created context object
 *  during the lifetime of this context object, which begins with the call to
 *  this function and ends when a call to bk511_context_preallocated_destroy
 *  returns. During the lifetime of the context object, the caller is obligated
 *  not to access this block of memory, i.e., the caller may not read or write
 *  the memory, e.g., by copying the memory contents to a different location or
 *  trying to create a second context object in the memory.
 *
 *  Returns: pointer to newly created context object.
 *  In:      prealloc: pointer to a rewritable contiguous block of memory of
 *                     size at least bk511_context_preallocated_size(flags)
 *                     bytes, as detailed above.
 *           flags:    which parts of the context to initialize.
 */
BK511_API bk511_context *bk511_context_preallocated_create(
    void *prealloc,
    unsigned int flags
) BK511_ARG_NONNULL(1) BK511_WARN_UNUSED_RESULT;

/** Determine the memory size of a bk511 context object to be copied into
 *  caller-provided memory.
 *
 *  Returns: the required size of the caller-provided memory block.
 *  In:      ctx: pointer to a context to copy (not bk511_context_static).
 */
BK511_API size_t bk511_context_preallocated_clone_size(
    const bk511_context *ctx
) BK511_ARG_NONNULL(1) BK511_WARN_UNUSED_RESULT;

/** Copy a bk511 context object into caller-provided memory.
 *
 *  The block of memory is exclusively owned by the created context object
 *  during the lifetime of this context object; see
 *  bk511_context_preallocated_create for details.
 *
 *  Cloning bk511_context_static is not possible, and should not be emulated by
 *  the caller (e.g., using memcpy). Create a new context instead.
 *
 *  Returns: pointer to a newly created context object.
 *  Args:    ctx:      pointer to a context to copy (not bk511_context_static).
 *  In:      prealloc: pointer to a rewritable contiguous block of memory of
 *                     size at least bk511_context_preallocated_clone_size(ctx)
 *                     bytes, suitably aligned to hold an object of any type.
 */
BK511_API bk511_context *bk511_context_preallocated_clone(
    const bk511_context *ctx,
    void *prealloc
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_WARN_UNUSED_RESULT;

/** Destroy a bk511 context object that has been created in caller-provided
 *  memory.
 *
 *  The context pointer may not be used afterwards.
 *
 *  The context to destroy must have been created using
 *  bk511_context_preallocated_create or bk511_context_preallocated_clone.
 *  Passing a context created with bk511_context_create or bk511_context_clone
 *  results in undefined behavior; use bk511_context_destroy instead.
 *
 *  If required, it is the responsibility of the caller to deallocate the block
 *  of memory properly after this function returns, e.g., by calling free on
 *  the preallocated pointer given to bk511_context_preallocated_create or
 *  bk511_context_preallocated_clone.
 *
 *  Args: ctx: pointer to a context to destroy, constructed using
 *             bk511_context_preallocated_create or
 *             bk511_context_preallocated_clone (not bk511_context_static).
 */
BK511_API void bk511_context_preallocated_destroy(
    bk511_context *ctx
) BK511_ARG_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif /* BK511_PREALLOCATED_H */

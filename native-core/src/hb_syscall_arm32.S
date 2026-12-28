/*
 * ARM32 EABI (armeabi-v7a) raw 6-argument Linux syscall trampoline.
 *
 * Why a standalone assembly unit rather than inline asm on ARM32:
 * Android NDK compiles armeabi-v7a in Thumb-2 mode with frame pointer enabled,
 * where r7 serves as the frame pointer. Binding `register long r7 __asm__("r7")`
 * in inline asm either fails to compile or corrupts stack unwinding.
 *
 * AAPCS calling convention for:
 *   long hb_arm32_raw_syscall6(long nr, long a0, long a1, long a2,
 *                              long a3, long a4, long a5);
 * Entry:
 *   r0 = nr
 *   r1 = a0
 *   r2 = a1
 *   r3 = a2
 *   [sp + 0] = a3
 *   [sp + 4] = a4
 *   [sp + 8] = a5
 * Linux ARM EABI syscall ABI:
 *   r7 = nr, r0 = a0, r1 = a1, r2 = a2, r3 = a3, r4 = a4, r5 = a5; svc #0 -> r0.
 */
#if defined(__arm__)
    .syntax unified
    .text
    .align 2
    .global hb_arm32_raw_syscall6
    .hidden hb_arm32_raw_syscall6
    .type hb_arm32_raw_syscall6, %function
hb_arm32_raw_syscall6:
    .fnstart
    push {r4, r5, r7, lr}
    .save {r4, r5, r7, lr}
    mov  r7, r0          /* nr -> r7 */
    mov  r0, r1          /* a0 -> r0 */
    mov  r1, r2          /* a1 -> r1 */
    mov  r2, r3          /* a2 -> r2 */
    ldr  r3, [sp, #16]   /* a3 (4 pushed regs = 16 bytes) -> r3 */
    ldr  r4, [sp, #20]   /* a4 -> r4 */
    ldr  r5, [sp, #24]   /* a5 -> r5 */
    svc  #0
    pop  {r4, r5, r7, pc}
    .fnend
    .size hb_arm32_raw_syscall6, .-hb_arm32_raw_syscall6
    .section .note.GNU-stack,"",%progbits
#endif

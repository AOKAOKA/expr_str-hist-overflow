/*
 * arm64 模块必需/标准占位节（对应 arch/arm64/include/asm/module.lds.h）：
 *   .plt / .init.plt 必须存在，否则 module_frob_arch_sections() 返回 -ENOEXEC
 *   （arch/arm64/kernel/module-plts.c:309-313）；内核随后会把它们改成
 *   SHT_NOBITS 并按实际 CALL26/JUMP26 需求计算大小。
 *   ftrace_trampoline 两节在 CONFIG_DYNAMIC_FTRACE 未开时非必需，按标准补齐。
 */
	.section .plt,"ax",@progbits
	.byte 0
	.section .init.plt,"ax",@progbits
	.byte 0
	.section .text.ftrace_trampoline,"ax",@progbits
	.byte 0
	.section .init.text.ftrace_trampoline,"ax",@progbits
	.byte 0

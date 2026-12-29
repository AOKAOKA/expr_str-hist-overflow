/*
 * 空的 __versions 节：必须存在且带 SHF_ALLOC。
 * find_sec() 要求 SHF_ALLOC；size=0 时 check_version() 中 num_versions=0，
 * 循环不执行，pr_warn_once 后返回 1（通过）。
 */
	.section __versions,"a",@progbits
	.balign 8

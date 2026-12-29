/*
 * mini.c - minimal test kernel module for
 *   6.6.118-android15-8-g554929766a0d-abogki544555896-4k (arm64, 4K pages, GKI)
 *
 * Loaded by expr_str_poc.c to demonstrate arbitrary kernel module loading
 * (finit_module() == 0) under SELinux Enforcing=1. init only prints
 * "mini init" and returns 0; no privilege is granted by this module.
 *
 * Static requirements of the target module loader:
 *   - exact vermagic string (below)
 *   - __versions section present with SHF_ALLOC (empty is accepted when
 *     CONFIG_MODULE_SIG_FORCE is unset and check_version() sees 0 entries)
 *   - KCFI typeids matching the call sites (init_module / cleanup_module)
 *   - .gnu.linkonce.this_module laid out as struct module (size 0x600):
 *       name @0x18, init @0x188, exit @0x5b8
 *   - only imports _printk, which is an unprotected GKI symbol
 */
#define VERMAGIC_STRING \
	"6.6.118-android15-8-g554929766a0d-abogki544555896-4k SMP preempt mod_unload modversions aarch64"

/* 设备 vmlinux 已导出（__ksymtab）且在 9296 项 gki_is_module_unprotected_symbol 表内 */
extern int _printk(const char *fmt, ...);

/* 让 .text 非空，避免 MOD_TEXT 尺寸为 0 时的边界情况（非必需但更接近常规模块） */
__attribute__((section(".text"), used))
int mini_text_dummy(void)
{
	return 0;
}

/* 设备 do_one_initcall -> do_boottime_initcall 调用点期望 typeid = 0x36b1c5a6 */
__attribute__((section(".init.text"), used))
int init_module(void)
{
	_printk("mini init\n");
	return 0;
}

/* 设备 __arm64_sys_delete_module 对 mod->exit 期望 typeid = 0xa540670c */
__attribute__((section(".exit.text"), used))
void cleanup_module(void)
{
}

/*
 * 设备 struct module 布局（BTF：size=1536=0x600）：
 *   name @ 0x18 (char[56])
 *   init @ 0x188 (int (*)(void))
 *   exit @ 0x5b8 (void (*)(void))
 * 等价于 modpost 生成的 __this_module 最小静态初始化；其余字段由内核初始化。
 */
struct mini_module_stub {
	unsigned char pad0[0x18];
	char name[56];
	unsigned char pad1[0x188 - 0x18 - 56];
	int (*init)(void);
	unsigned char pad2[0x5b8 - 0x188 - 8];
	void (*exit)(void);
	unsigned char pad3[0x600 - 0x5b8 - 8];
};

typedef char mini_module_size_check[(sizeof(struct mini_module_stub) == 0x600) ? 1 : -1];

__attribute__((section(".gnu.linkonce.this_module"), used, aligned(64)))
struct mini_module_stub __this_module = {
	.name = "mini",
	.init = init_module,
	.exit = cleanup_module,
};

__attribute__((section(".modinfo"), used, aligned(1)))
static const char mini_modinfo[] =
	"vermagic=" VERMAGIC_STRING "\0"
	"name=mini\0"
	"license=GPL\0"
	"depends=\0";

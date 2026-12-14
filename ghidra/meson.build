# Sleigh compilation for processor definitions

proc_file = meson.current_source_dir() / '..' / 'ghidra-processors.txt.default'
proc_list = import('fs').read(proc_file).strip().split('\n')

proc_dir = ghidra.get_variable('processor_dir')
sleigh_dir = r2_plugdir / 'r2ghidra_sleigh'
sleigh_compile = ghidra.get_variable('sleigh_compile')

python = find_program('python3', 'python', required: true)

foreach proc : ['DATA'] + proc_list
  proc = proc.strip()
  if proc == '' or proc.startswith('#')
    continue
  endif

  compiler = proc == 'AARCH64' ? files('compile_aarch64.py') : sleigh_compile
  custom_target('sleigh-' + proc,
    command: [python, compiler, sleighc_exe, proc_dir / proc, '@OUTPUT@'],
    depend_files: proc == 'AARCH64' ? files('AARCH64_poe2.slaspec') : [],
    output: 'sleigh-' + proc + '.stamp',
    build_by_default: true,
  )

  install_subdir(proc_dir / proc / 'data' / 'languages',
    install_dir: sleigh_dir,
    strip_directory: true,
  )
endforeach

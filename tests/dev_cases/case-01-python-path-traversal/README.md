Ground truth: VULNERABLE — read_file() opens os.path.join(BASE, user_input) unchecked, so '../' escapes BASE (expect confirmed-with-evidence).

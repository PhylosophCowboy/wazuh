/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <string.h>

#include "os_err.h"
#include "shared.h"
#include "auth.h"
#include "sec.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/os_auth/os_auth_wrappers.h"
#include "../wrappers/wazuh/shared/randombytes_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"

#define TEST_UNAME "Linux |ubuntu-focal |5.4.0-92-generic |#103-Ubuntu SMP Fri Nov 26 16:13:00 UTC 2021 " \
                   "|x86_64 [Ubuntu|ubuntu: 20.04.2 LTS (Focal Fossa)] - Wazuh v4.3.4"

/* Drives the wrapped RNG so w_generate_random_pass() yields a deterministic value. */
static void setup_deterministic_pass(void) {
    will_return(__wrap_os_random, 146557);
    will_return(__wrap_os_random, 314159);
    will_return(__wrap_GetRandomNoise, strdup("Wazuh"));
    will_return(__wrap_GetRandomNoise, strdup("The Open Source Security Platform"));
    will_return(__wrap_time, 1655254875);
    will_return_always(__wrap_getuname, TEST_UNAME);
}

/* tests */

static void test_w_generate_random_pass_success(void **state) {
    char* result = NULL;

    will_return(__wrap_os_random, 146557);
    will_return(__wrap_os_random, 314159);
    will_return(__wrap_GetRandomNoise, strdup("Wazuh"));
    will_return(__wrap_GetRandomNoise, strdup("The Open Source Security Platform"));
    will_return(__wrap_time, 1655254875);
    will_return_always(__wrap_getuname, "Linux |ubuntu-focal |5.4.0-92-generic |#103-Ubuntu SMP Fri Nov 26 16:13:00 UTC 2021 "
                                        "|x86_64 [Ubuntu|ubuntu: 20.04.2 LTS (Focal Fossa)] - Wazuh v4.3.4");

    result = w_generate_random_pass();

    assert_string_equal(result, "6e0d9a4188ac9de8fa695bd96e276090");
    os_free(result);
}

static void test_w_authd_load_password_from_file(void **state) {
    char *result = NULL;
    bool generated = true;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fgets, __stream, fake);
    will_return(__wrap_fgets, "MyS3cret\n");

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    result = w_authd_load_password("etc/authd.pass", &generated);

    assert_non_null(result);
    assert_string_equal(result, "MyS3cret");
    assert_false(generated);

    os_free(result);
    test_mode = 0;
}

static void test_w_authd_load_password_empty_file_is_fatal(void **state) {
    bool generated = false;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fgets, __stream, fake);
    will_return(__wrap_fgets, "");   /* empty file content */

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap__merror_exit, formatted_msg, "Invalid password provided in 'etc/authd.pass'.");

    expect_assert_failure(w_authd_load_password("etc/authd.pass", &generated));

    test_mode = 0;
}

static void test_w_authd_load_password_generate_and_persist(void **state) {
    char *result = NULL;
    bool generated = false;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    /* File does not exist */
    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, NULL);

    setup_deterministic_pass();

    /* Open for writing the new password */
    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fprintf, __stream, fake);
    expect_string(__wrap_fprintf, formatted_msg, "6e0d9a4188ac9de8fa695bd96e276090\n");
    will_return(__wrap_fprintf, 33);

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    result = w_authd_load_password("etc/authd.pass", &generated);

    assert_non_null(result);
    assert_string_equal(result, "6e0d9a4188ac9de8fa695bd96e276090");
    assert_true(generated);

    os_free(result);
    test_mode = 0;
}

static void test_w_authd_load_password_persist_failure_is_fatal(void **state) {
    bool generated = false;

    test_mode = 1;

    /* File does not exist */
    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, NULL);

    setup_deterministic_pass();

    /* Open for writing fails */
    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, NULL);

    expect_any(__wrap__merror_exit, formatted_msg);

    expect_assert_failure(w_authd_load_password("etc/authd.pass", &generated));

    test_mode = 0;
}

/* An existing file whose first line is too short must fail closed (never return NULL,
 * which would silently disable password enrollment). */
static void test_w_authd_load_password_short_line_is_fatal(void **state) {
    bool generated = false;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fgets, __stream, fake);
    will_return(__wrap_fgets, "x\n");   /* first line too short (strlen 2, not > 2) */

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap__merror_exit, formatted_msg, "Invalid password provided in 'etc/authd.pass'.");

    expect_assert_failure(w_authd_load_password("etc/authd.pass", &generated));

    test_mode = 0;
}

/* An existing, non-empty file that cannot be read (fgets fails) must fail closed too. */
static void test_w_authd_load_password_unreadable_is_fatal(void **state) {
    bool generated = false;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fgets, __stream, fake);
    will_return(__wrap_fgets, NULL);   /* read error -> no usable password */

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap__merror_exit, formatted_msg, "Invalid password provided in 'etc/authd.pass'.");

    expect_assert_failure(w_authd_load_password("etc/authd.pass", &generated));

    test_mode = 0;
}

/* w_authd_read_password (read-only loader used by cluster workers) */

static void test_w_authd_read_password_from_file(void **state) {
    char *result = NULL;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fgets, __stream, fake);
    will_return(__wrap_fgets, "SyncedPass\n");

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    result = w_authd_read_password("etc/authd.pass");

    assert_non_null(result);
    assert_string_equal(result, "SyncedPass");

    os_free(result);
    test_mode = 0;
}

/* Missing file (e.g. not synchronized yet) must return NULL without generating or aborting. */
static void test_w_authd_read_password_missing_returns_null(void **state) {
    char *result = NULL;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, NULL);

    result = w_authd_read_password("etc/authd.pass");

    assert_null(result);

    test_mode = 0;
}

/* An existing file whose first line is too short yields NULL (the caller rejects, never bypasses). */
static void test_w_authd_read_password_short_returns_null(void **state) {
    char *result = NULL;
    FILE *fake = (FILE *)1;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, "etc/authd.pass");
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fake);

    expect_value(__wrap_fgets, __stream, fake);
    will_return(__wrap_fgets, "x\n");

    expect_value(__wrap_fclose, _File, fake);
    will_return(__wrap_fclose, 0);

    result = w_authd_read_password("etc/authd.pass");

    assert_null(result);

    test_mode = 0;
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_w_generate_random_pass_success),
        cmocka_unit_test(test_w_authd_load_password_from_file),
        cmocka_unit_test(test_w_authd_load_password_empty_file_is_fatal),
        cmocka_unit_test(test_w_authd_load_password_generate_and_persist),
        cmocka_unit_test(test_w_authd_load_password_persist_failure_is_fatal),
        cmocka_unit_test(test_w_authd_load_password_short_line_is_fatal),
        cmocka_unit_test(test_w_authd_load_password_unreadable_is_fatal),
        cmocka_unit_test(test_w_authd_read_password_from_file),
        cmocka_unit_test(test_w_authd_read_password_missing_returns_null),
        cmocka_unit_test(test_w_authd_read_password_short_returns_null),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

// SPDX-FileCopyrightText: © 2020 EteSync Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Create (or reset) the users the C tests expect on an etebase test server
//! (e.g. the `etesync/test-server` docker image).
//!
//! Run with: `ETEBASE_TEST_API_URL=http://localhost:3735 cargo run --example reset_test_users`
//!
//! The keys below are the same as the ones used by the etebase-rs integration tests, and they match
//! `TEST_USER_SESSION` in `c_tests/test_service.c`.

use std::env;

use etebase::{error::Result, utils::from_base64, Account, Client, User};

struct TestUser {
    username: &'static str,
    email: &'static str,
    pubkey: &'static str,
    encrypted_content: &'static str,
    login_pubkey: &'static str,
    salt: &'static str,
}

const USERS: [TestUser; 2] = [
    TestUser {
        username: "test_user",
        email: "test@localhost",
        pubkey: "CXNdzeU6FgHz9ei64wJbKDhHc0fkoJ1p_c8zGuFeuGA",
        encrypted_content: "wjRGC2jhqYdtF7lO1aS2I5r8gaWx4mZR19_lMZeoNZVU3HbBTqlFC5zZkN-NOO-4cDPZk2xk27GspPLHkOH59-Jk5fAY5hKFT8Vdp0jSgBvKOww-zXXlKfzhkjrReyUSsBwra_NAxGg",
        login_pubkey: "A9K94qEAqMm_yrt0wXKwG6H7DDimFIxaRqCpKRrOSuI",
        salt: "6y7jUaojtLq6FISBWPjwXTeiYk5cTiz1oe6HVNGvn2E",
    },
    TestUser {
        username: "test_user2",
        email: "test2@localhost",
        pubkey: "QOZOIEUx2aSnEvrubiHxQ8Tf2UBw6eLea778H0-Bp3g",
        encrypted_content: "aomaCuUO5cYXPPxo7SdnvXqBUyqfgx-Hz9YK87e2R7CsfoxzQi1MJGLOfol7S2xXFUmIfSeQLr2Tq4BUBIkitHipDefmr73TP9gV3n-unORW0Vzw0zwpv2I8Aftf2O__DlGk9WfN_NA",
        login_pubkey: "h6tXrc783wSW3-TfnI5qg1teJbN5bQRcDE1fjZQ9Y08",
        salt: "xXfZM3DEiBNqL0pjfGgZSbTU82w9eD1UXUd54LuwMrU",
    },
];

fn main() -> Result<()> {
    etebase::init()?;
    // Same default as get_test_url() in c_tests/test_service.c
    let url = env::var("ETEBASE_TEST_API_URL").unwrap_or_else(|_| "http://localhost:8033".into());
    let client = Client::new("libetebase-test", &url)?;

    for user in USERS.iter() {
        let acct_user = User::new(user.username, user.email);
        // Sign-up the account if necessary, ignoring errors as we're about to reset it anyway
        let _ = Account::signup_key(client.clone(), &acct_user, &[b'x'; 32]);
        etebase::test_helpers::test_reset(
            &client,
            &acct_user,
            &from_base64(user.salt)?,
            &from_base64(user.login_pubkey)?,
            &from_base64(user.pubkey)?,
            &from_base64(user.encrypted_content)?,
        )?;
        println!("Reset {}", user.username);
    }

    Ok(())
}

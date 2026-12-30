# SST C API Examples

This directory contains several example programs that demonstrate how to use the `sst-c-api` with the main [SST (Secure Swarm Toolkit) repo](https://github.com/iotauth/iotauth).

For the rest of this document, we use `$SST_ROOT` for the root directory of SST’s main repository (`iotauth`), and this repository (`sst-c-api`) is assumed to be checked out as a submodule under `$SST_ROOT/entity/c`.

The links below point to the build and run instructions for each example. This file gives a high-level overview and links into those examples.

## Shared Auth setup

Auth-backed examples require the main repository and its initialized submodules,
the [C build prerequisites](../README.md#prerequisites), Java and Maven, and
Node.js/npm for credential generation. CI uses JDK 17. Set `$SST_ROOT` in each
terminal where you run the commands below.

Build Auth from its parent Maven project so its library dependencies are built
together, then generate the default example credentials and databases:

```sh
export SST_ROOT=/absolute/path/to/iotauth
cd "$SST_ROOT"
mvn -B package --file auth/pom.xml
cd "$SST_ROOT/examples"
./generateAll.sh -p asdf
```

`asdf` is the example password used in CI. Use the same password when generating
credentials and starting Auth. IPFS examples need `-g configs/file_sharing.graph`
on the generation command instead of the default graph; follow their READMEs.
Restart Auth after regenerating its credentials or databases.

Start Auth101 in a separate terminal and leave it running:

```sh
cd "$SST_ROOT/auth/auth-server"
java -jar target/auth-server-jar-with-dependencies.jar -p ../properties/exampleAuth101.properties --password=asdf
```

Relative credential paths in entity configs are resolved from the **process
working directory**, not the config file's directory. The example-specific
instructions below use the working directories expected by their configs.

---

## 1. Server–Client Example

A minimal example showing how to build a secure client–server application using SST:

- Uses Auth to distribute session keys between a client and a server.
- Demonstrates basic secure messaging over TCP channels.
- Shows how to configure entities via `.config` files and connect them through Auth.

For compilation and step-by-step run instructions, see:

- [`server_client_example/README.md`](./server_client_example/README.md)

---

## 2. IPFS Examples

Examples that integrate SST with [IPFS](https://ipfs.tech/) to realize a secure file-sharing workflow:

- `entity_uploader` encrypts a file with an SST session key and uploads it to IPFS.
- `entity_downloader` obtains the file hash and session key information from a file system manager, retrieves the encrypted file from IPFS, and decrypts it using SST.
- Includes C entities and older C++ examples that call the C API.
- The separate C++17 API examples live under [`../cpp/examples/ipfs_examples/`](../cpp/examples/ipfs_examples/README.md).

For compilation and step-by-step run instructions, see:

- Higher-level description in the main SST repo:  
  [`$SST_ROOT/examples/file_sharing/README.md`](https://github.com/iotauth/iotauth/tree/main/examples/file_sharing)
- C example: [`ipfs_examples/c/README.md`](./ipfs_examples/c/README.md)  
- C++ example using the C API: [`ipfs_examples/cpp/README.md`](./ipfs_examples/cpp/README.md)

---

## 3. File Block Encrypt Example

An example focused on **block-based file encryption**, inspired by RocksDB-style block layouts:

- Random byte buffers representing key–value entries are packed into fixed-size (32 KiB) blocks.
- Remaining space in a block is zero-padded.
- Each file uses a session key obtained via SST; all ten blocks in that file share the key.
- Multiple encrypted blocks are written into files, along with metadata describing the session keys used.
- A separate reader:
  - Loads metadata.
  - Requests corresponding session keys.
  - Decrypts the blocks and verifies them against plaintext copies.

For compilation and step-by-step run instructions, see:

- [`file_block_encrypt_example/README.md`](./file_block_encrypt_example/README.md)

---

## 4. SST Testbed

A testbed for experimenting with attacks on SST, using C++ programs that call the C API.

- Uses Auth, example entities, and CSV-driven traffic patterns.
- Includes:
  1. **Basic messaging** between client and server.
  2. **Replay attack** scenarios (sequence number manipulation).
  3. **Denial of Service (DoS) attacks**:
     - To Auth via excessive session key requests (DoSK).
     - To server via repeated message sending (DoSM).
     - To server (and indirectly Auth) via repeated connection requests (DoSC).
  4. **Distributed DoS (DDoS)-style scenarios** with multiple clients.

For compilation steps, and detailed instructions for each scenario, see:

- [`SST_Testbed/README.md`](./SST_Testbed/README.md)

---

## 5. Physical Presence Example

A robot and a locker that use Auth's verification plans (needs `-DSST_BUILD_PHYSICAL=ON`, which the example turns on itself):

- Auth attaches a plan to each session key, naming the physical checks an action needs and the method selected for each.
- The robot checks with its camera that no person is near before gripping, then gets a key for the locker.
- The two run the plan's cooperative check (for example `PROXIMITY` by IR) over the SST session, and each side acts only with fresh, passing evidence.

For compilation and run instructions, see:

- [`physical_presence/README.md`](./physical_presence/README.md)

---

Each of these examples is designed to be run together with the Java Auth server in `$SST_ROOT/auth/auth-server/`. 
For deeper background on the architecture and example setups, refer to the corresponding `README.md` files in the main SST (`iotauth`) repository as well.

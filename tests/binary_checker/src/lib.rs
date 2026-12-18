#[cfg(test)]
mod tests {
    use std::{io::Read, path::PathBuf, str::FromStr};

    use riscv_transpiler::ir::{
        simple_instruction_set::{preprocess_bytecode_for_setup_and_execution, InstructionName},
        FullUnsignedMachineDecoderConfig,
    };

    fn read_text_section(app_dist_path: &str) -> Vec<u32> {
        let mut binary = vec![];

        let zksync_os_path =
            std::env::var("ZKSYNC_OS_DIR").unwrap_or_else(|_| String::from("../../zksync_os"));
        let file_path = PathBuf::from_str(&zksync_os_path)
            .unwrap()
            .join(app_dist_path);
        let mut file = std::fs::File::open(file_path).unwrap();
        file.read_to_end(&mut binary).unwrap();
        assert!(binary.len() % 4 == 0);

        binary
            .as_chunks()
            .0
            .iter()
            .map(|el| u32::from_le_bytes(*el))
            .collect()
    }

    // Rust emits this marker in unreachable code when using panic=abort.
    const CANONICAL_UNIMP: u32 = 0xc0001073;

    fn unsupported_opcodes(text: &[u32]) -> Vec<(usize, u32)> {
        // SYSCOIN: The simulator forbids entry in the middle of a delegation.
        // Keccak-f1600 changes CSR within one run, so repeated words cannot
        // identify its continuations. Use the decoder's checked setup slots.
        let (setup, execution) =
            preprocess_bytecode_for_setup_and_execution::<FullUnsignedMachineDecoderConfig>(text);
        execution
            .iter()
            .enumerate()
            .filter_map(|(pc, instr)| {
                (instr.name == InstructionName::Illegal
                    && setup[pc].name != InstructionName::ZicsrDelegation
                    && text[pc] != CANONICAL_UNIMP)
                    .then_some((pc, text[pc]))
            })
            .collect()
    }

    fn verify_binary(app: &str) {
        let illegal = unsupported_opcodes(&read_text_section(app));

        if !illegal.is_empty() {
            for (pc, opcode) in &illegal {
                println!("Unsupported opcode 0x{:08x} at PC = 0x{:08x}", opcode, pc);
            }
            panic!("Unsupported opcodes in binary");
        }
    }

    fn keccak_permutation() -> Vec<u32> {
        use riscv_transpiler::common_constants::{keccak_f1600_call_csr, NUM_KECCAK_F1600_CALLS};
        (0..NUM_KECCAK_F1600_CALLS)
            .map(|i| (keccak_f1600_call_csr(i) << 20) | 0x1073)
            .collect()
    }

    #[test]
    fn keccak_continuations_can_change_csr() {
        let mut text = keccak_permutation();
        text.push(CANONICAL_UNIMP);
        assert!(unsupported_opcodes(&text).is_empty());
    }

    #[test]
    fn repeated_illegal_words_are_not_delegations() {
        assert_eq!(unsupported_opcodes(&[0, 0]), vec![(0, 0), (1, 0)]);
    }

    #[test]
    #[should_panic(expected = "Keccak-f1600 run broken")]
    fn malformed_keccak_run_is_rejected() {
        let mut text = keccak_permutation();
        text[5] = text[0];
        unsupported_opcodes(&text);
    }

    #[test]
    #[ignore = "runs only on CI / explicit opt-in"]
    fn verify_default_binaries() {
        verify_binary("dist/singleblock_batch/app.text");
        verify_binary("dist/multiblock_batch/app.text")
    }
}

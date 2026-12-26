use zk_ee::{system::AccountDataRequest, utils::UsizeAlignedByteBox};

use super::*;
use crate::bootloader::{
    block_flow::tx_loop::TxLoopOp, transaction_flow::zk::ZkTransactionFlowOnlyEOA,
};
use zk_ee::memory::stack_trait::Stack;
use zk_ee::system::{IOTeardown, Resource};

impl<
        S: EthereumLikeTypes<Metadata = zk_ee::system::metadata::zk_metadata::ZkMetadata>,
        BlockEA: TxHashesAccumulator,
        BatchEA: TxHashesAccumulator,
    > TxLoopOp<S> for ZKHeaderStructureTxLoop<BlockEA, BatchEA>
where
    S::IO: IOSubsystemExt + IOTeardown<S::IOTypes>,
    S::Metadata: ZkSpecificMetadata,
{
    type BlockDataKeeper = ZKBasicBlockDataKeeper<BlockEA, S::Allocator>;
    // we write only enforced tx hashes to the batch data, so it can be anything that implements tx hashes accumulator
    type BatchDataKeeper = BatchEA;

    fn loop_op<'a, Config: BasicBootloaderExecutionConfig>(
        system: &mut System<S>,
        system_functions: &mut HooksStorage<S, S::Allocator>,
        mut memories: RunnerMemoryBuffers<'a>,
        block_data: &mut Self::BlockDataKeeper,
        batch_data: &mut Self::BatchDataKeeper,
        result_keeper: &mut impl ResultKeeperExt<EthereumIOTypesConfig>,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<(), BootloaderSubsystemError> {
        cycle_marker::start!("run_tx_loop");

        #[cfg(feature = "dev-frame-vm")]
        let canonical_frames =
            BasicBootloader::<S, ZkTransactionFlowOnlyEOA<S>>::canonical_block_profile(system)?;
        #[cfg(feature = "dev-frame-vm")]
        let (mut execution_gas_used, mut state_gas_used, mut paid_gas_used) = (0u64, 0u64, 0u64);
        let mut is_first_tx = true;
        // Service blocks are blocks that only contain service transactions,
        // optionally prefixed by a single upgrade tx.
        let mut is_service_block = false;
        let mut can_start_service_block_after_upgrade = false;

        // TODO use preallocated data buffer?

        // now we can run every transaction
        while let Some(r) = {
            let allocator = system.get_allocator();
            system.try_begin_next_tx(move |tx_length_in_bytes| {
                UsizeAlignedByteBox::preallocated_in(tx_length_in_bytes, allocator)
            })
        } {
            match r {
                Err(err) => {
                    system_log!(
                        system,
                        "Failure while reading tx from oracle: decoding error = {err:?}\n",
                    );
                    result_keeper.tx_processed(Err(InvalidTransaction::InvalidEncoding));
                }
                Ok((_next_tx_len_bytes, initial_calldata_buffer)) => {
                    // warm up the coinbase formally
                    {
                        let mut inf_resources = S::Resources::FORMAL_INFINITE;
                        system
                            .io
                            .read_account_properties(
                                ExecutionEnvironmentType::NoEE,
                                &mut inf_resources,
                                &system.get_coinbase(),
                                AccountDataRequest::empty(),
                            )
                            .expect("must heat coinbase");
                    }

                    system_log!(system, "====================================\n",);
                    system_log!(system, "TX execution begins\n");

                    tracer.begin_tx(initial_calldata_buffer.as_slice());

                    // Take a snapshot in case we need to invalidate the
                    // transaction to seal the block.
                    // This can happen if any of the block limits (native, gas, pubdata
                    // logs) is reached by the current transaction.
                    let pre_tx_rollback_handle = system.start_global_frame()?;

                    // We will give the full buffer here, and internally we will use parts of it to give forward to EEs
                    cycle_marker::start!("process_transaction");

                    // TODO: consider actually using block_data here
                    let mut nop_keeper = NopTransactionDataKeeper;

                    #[cfg(feature = "dev-frame-vm")]
                    let tx_result = if canonical_frames {
                        BasicBootloader::<S, ZkTransactionFlowOnlyEOA<S>>::process_canonical_block_transaction::<Config>(
                            initial_calldata_buffer, system, system_functions, memories.reborrow(),
                            is_first_tx, &mut nop_keeper, tracer, validator, execution_gas_used, state_gas_used,
                        )
                    } else {
                        BasicBootloader::<S, ZkTransactionFlowOnlyEOA<S>>::process_transaction::<
                            Config,
                        >(
                            initial_calldata_buffer,
                            system,
                            system_functions,
                            memories.reborrow(),
                            is_first_tx,
                            &mut nop_keeper,
                            tracer,
                            validator,
                        )
                    };
                    #[cfg(not(feature = "dev-frame-vm"))]
                    let tx_result =
                        BasicBootloader::<S, ZkTransactionFlowOnlyEOA<S>>::process_transaction::<
                            Config,
                        >(
                            initial_calldata_buffer,
                            system,
                            system_functions,
                            memories.reborrow(),
                            is_first_tx,
                            &mut nop_keeper,
                            tracer,
                            validator,
                        );

                    cycle_marker::end!("process_transaction");

                    tracer.finish_tx();

                    if system
                        .io
                        .transaction_cache_memory_limit_hit_for_current_tx()
                    {
                        system_log!(
                            system,
                            "Tx exhausted its preimage-cache memory budget (OON)\n",
                        );
                    }

                    // Raw preimages are retained for the whole block and are
                    // intentionally not part of frame rollback. If this tx
                    // encountered their hard memory cap, treat it like any
                    // other block limit before fees or tx effects can commit.
                    if system.io.block_scoped_cache_limit_hit_for_current_tx() {
                        system_log!(system, "Tx reached block-scoped cache limit\n",);
                        system.finish_global_frame(Some(&pre_tx_rollback_handle))?;
                        result_keeper
                            .tx_processed(Err(InvalidTransaction::BlockNativeLimitReached));
                        continue;
                    }

                    match tx_result {
                        Err(TxError::Internal(err)) => {
                            system_log!(system, "Tx execution result: Internal error = {err:?}\n",);
                            // Finish the frame opened before processing the tx
                            system.finish_global_frame(None)?; // TODO should we use pre_tx_rollback_handle here?
                            return Err(err);
                        }
                        Err(TxError::Validation(err)) => {
                            system_log!(
                                system,
                                "Tx execution result: Validation error = {err:?}\n",
                            );
                            // Revert to state before transaction
                            system.finish_global_frame(Some(&pre_tx_rollback_handle))?;
                            result_keeper.tx_processed(Err(err));
                        }
                        Ok(tx_processing_result) => {
                            system_log!(
                                system,
                                "Tx execution result = {:?}\n",
                                &tx_processing_result,
                            );

                            // Check for service block invariants
                            let starts_service_block = check_for_service_block_invariants(
                                is_service_block,
                                is_first_tx,
                                tx_processing_result.is_service_tx,
                                can_start_service_block_after_upgrade,
                            )?;

                            // Do not update the accumulators yet, we may need to revert the transaction
                            #[cfg(not(feature = "dev-frame-vm"))]
                            let next_block_gas_used =
                                block_data.block_gas_used + tx_processing_result.gas_used;
                            #[cfg(not(feature = "dev-frame-vm"))]
                            let next_paid_gas = next_block_gas_used;
                            #[cfg(feature = "dev-frame-vm")]
                            let (next_execution, next_state, next_paid_gas) = {
                                let (execution, state) = tx_processing_result
                                    .frame_receipt
                                    .as_ref()
                                    .map_or((tx_processing_result.gas_used, 0), |r| {
                                        (r.block_execution_gas, r.state_gas)
                                    });
                                (
                                    execution_gas_used.checked_add(execution).ok_or_else(|| {
                                        internal_error!("block execution gas overflow")
                                    })?,
                                    state_gas_used.checked_add(state).ok_or_else(|| {
                                        internal_error!("block state gas overflow")
                                    })?,
                                    paid_gas_used
                                        .checked_add(tx_processing_result.gas_used)
                                        .ok_or_else(|| internal_error!("block fee gas overflow"))?,
                                )
                            };
                            #[cfg(feature = "dev-frame-vm")]
                            let next_block_gas_used = next_execution.max(next_state);
                            let next_block_pubdata_used =
                                block_data.block_pubdata_used + tx_processing_result.pubdata_used;
                            let block_logs_used = system.io.logs_len();
                            let next_block_blob_gas_used =
                                block_data.block_blob_gas_used + tx_processing_result.blob_gas_used;
                            let tx_status = matches!(
                                &tx_processing_result.result,
                                ExecutionResult::Success { .. }
                            );
                            let computational_native_used =
                                tx_processing_result.computational_native_used;
                            let next_block_computational_native_used = block_data
                                .block_computational_native_used
                                + computational_native_used;

                            // Check if the transaction made the block reach any of the limits
                            // for gas, native, pubdata or logs.
                            if let Err(err) = check_for_block_limits(
                                system,
                                next_block_gas_used,
                                next_block_computational_native_used,
                                next_block_pubdata_used,
                                block_logs_used,
                                next_block_blob_gas_used,
                            ) {
                                // Revert to state before transaction
                                system.finish_global_frame(Some(&pre_tx_rollback_handle))?;
                                result_keeper.tx_processed(Err(err));
                            } else {
                                let legacy_receipt = || {
                                    compute_receipt_hash(
                                        tx_processing_result.tx_type,
                                        &tx_status,
                                        &next_paid_gas,
                                        system.io.events_in_this_tx_iterator(),
                                    )
                                };
                                #[cfg(not(feature = "dev-frame-vm"))]
                                let receipt_hash = legacy_receipt();
                                #[cfg(feature = "dev-frame-vm")]
                                let receipt_hash = match &tx_processing_result.frame_receipt {
                                    None => legacy_receipt(),
                                    Some(executed) => {
                                        let receipt = receipt::frame::Receipt::new(
                                            next_paid_gas,
                                            executed.payer,
                                            &executed.results,
                                            system.io.events_in_this_tx_iterator(),
                                        )
                                        .map_err(|_| {
                                            internal_error!("inconsistent canonical frame receipt")
                                        })?;
                                        let hash = receipt.zk_leaf();
                                        result_keeper.canonical_frame_receipt(|out| {
                                            receipt.encode_into(out)
                                        });
                                        result_keeper.canonical_frame_fee(
                                            tx_processing_result.tx_hash,
                                            executed.observed_fee,
                                        );
                                        hash
                                    }
                                };
                                // Now update the accumulators
                                #[cfg(feature = "dev-frame-vm")]
                                {
                                    execution_gas_used = next_execution;
                                    state_gas_used = next_state;
                                    paid_gas_used = next_paid_gas;
                                }
                                block_data.block_gas_used = next_block_gas_used;
                                block_data.block_computational_native_used =
                                    next_block_computational_native_used;
                                block_data.block_pubdata_used = next_block_pubdata_used;
                                block_data.block_blob_gas_used = next_block_blob_gas_used;

                                if starts_service_block {
                                    is_service_block = true;
                                    can_start_service_block_after_upgrade = false;
                                } else if is_first_tx && tx_processing_result.is_upgrade_tx {
                                    can_start_service_block_after_upgrade = true;
                                } else if can_start_service_block_after_upgrade
                                    && !tx_processing_result.is_service_tx
                                {
                                    can_start_service_block_after_upgrade = false;
                                }

                                is_first_tx = false;

                                // Finish the frame opened before processing the tx
                                system.finish_global_frame(None)?;

                                let (status, output, contract_address) =
                                    match tx_processing_result.result {
                                        ExecutionResult::Success { output } => match output {
                                            ExecutionOutput::Call(output) => (true, output, None),
                                            ExecutionOutput::Create(output, contract_address) => {
                                                (true, output, Some(contract_address))
                                            }
                                        },
                                        ExecutionResult::Revert { output } => (false, output, None),
                                    };

                                block_data
                                    .transaction_hashes
                                    .push(tx_processing_result.tx_hash);
                                block_data.receipt_hashes.push(receipt_hash);
                                if tx_processing_result.is_priority_tx {
                                    block_data
                                        .enforced_transaction_hashes_accumulator
                                        .add_tx_hash(&tx_processing_result.tx_hash);
                                    // In the multiblock proving path the per-block enforced-tx
                                    // accumulator may be a no-op, but batch_data still collects
                                    // these hashes for the batch-level priority hash/count.
                                    batch_data.add_tx_hash(&tx_processing_result.tx_hash);
                                }
                                if tx_processing_result.is_upgrade_tx {
                                    block_data
                                        .upgrade_tx_recorder
                                        .add_upgrade_tx_hash(&tx_processing_result.tx_hash);
                                }
                                block_data.current_transaction_number = block_data
                                    .current_transaction_number
                                    .checked_add(1)
                                    .ok_or_else(|| {
                                        internal_error!("too many transactions in block")
                                    })?;

                                result_keeper.tx_processed(Ok(TxProcessingOutput {
                                    status,
                                    output: &output,
                                    contract_address,
                                    gas_used: tx_processing_result.gas_used,
                                    gas_refunded: tx_processing_result.gas_refunded,
                                    computational_native_used,
                                    native_used: tx_processing_result.native_used,
                                    pubdata_used: tx_processing_result.pubdata_used,
                                }));

                                // Only bump tx number when tx is successful
                                system.finish_valid_tx()?;
                            }
                        }
                    }

                    system_log!(system, "TX execution ends\n");
                    system_log!(system, "====================================\n");
                }
            }
        }

        #[cfg(feature = "zksys-5757")]
        {
            use crate::bootloader::transaction::rlp_encoded::frame_wire::profile::NEVM_CHAIN_ID;
            // SYSCOIN: GenesisUpgrade initializes SystemContext during block one. Check the resulting
            // authenticated storage on every block, including blocks with no transactions.
            if super::post_tx_op::read_settlement_layer_chain_id(&mut system.io)
                != ruint::aliases::U256::from(NEVM_CHAIN_ID)
            {
                return Err(internal_error!("zkSYS must settle directly to NEVM 57").into());
            }
        }
        cycle_marker::end!("run_tx_loop");

        Ok(())
    }
}

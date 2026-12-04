//! Non-blocking background OS worker jobs for the GPUI shell.
//!
//! Heavy work — Auto Analysis, binary loading/project import, decompilation,
//! pane/reverse cache scanning, whole-binary searches, and live debugger
//! process/stop queries — runs on named OS worker threads and streams progress
//! back via `std::sync::mpsc` channels. The GPUI UI thread only polls channels
//! via non-blocking `try_recv()` and repaints with `cx.notify()`.

use crate::checksum::report_for;
use crate::gpui_actions::{search_memory_lines, search_text_lines};
use crate::gpui_panes::{
    compute_reverse_cache_bundle, decompile_with_engine, defined_data_lines, defined_string_lines,
    entropy_lines, relocation_lines, DecompEngine, DecompRecord, ImportNavRow, PaneLine,
    ProgramReverseStats, StringNavRow,
};
use crate::listing::DecodeUiOpts;
use crate::menu_actions::{address_table_hits, decompile_entry_for_va};
use ghidrust_core::process::{process_list, process_wait, ProcessInfo, WaitResult};
use ghidrust_core::{
    analyzer_supports_gpu, disassemble_range_ex_opts, load_path, recover_obfuscated_strings,
    run_analyzers_opts, scan_ascii_strings, scan_crypt_constants, scan_crypto_capabilities,
    set_preferred_bulk_mode, xrefs_to, BulkScanMode, Program, Project, RecoverStringsOpts,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::mpsc::RecvError;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread::ThreadId;
use std::time::Instant;

/// Cache key identifying a loaded `Program` + analysis snapshot.
pub(crate) type ReverseCacheKey = (String, u64, usize, usize, usize, usize, bool);

/// Cache key identifying raw byte contents of a loaded `Program` for tool panes.
pub(crate) type PaneCacheKey = (String, u64, usize);

pub(crate) fn reverse_cache_key(prog: &Program, analyzed: bool) -> ReverseCacheKey {
    let bytes = prog.blocks.iter().map(|b| b.bytes.len()).sum();
    (
        prog.name.clone(),
        prog.image_base,
        bytes,
        prog.analysis.functions.len(),
        prog.analysis.references.len(),
        prog.analysis.symbols.len(),
        analyzed,
    )
}

pub(crate) fn pane_cache_key(prog: &Program) -> PaneCacheKey {
    let bytes = prog.blocks.iter().map(|b| b.bytes.len()).sum();
    (prog.name.clone(), prog.image_base, bytes)
}

/// Precomputed Reverse navigator/header stats, strings, imports, and overview lines.
#[derive(Clone)]
pub(crate) struct ReverseCacheBundle {
    pub key: ReverseCacheKey,
    pub stats: ProgramReverseStats,
    pub strings: Vec<StringNavRow>,
    pub imports: Vec<ImportNavRow>,
    pub overview_key: PaneCacheKey,
    pub overview_lines: Vec<String>,
}

impl ReverseCacheBundle {
    pub(crate) fn compute(prog: &Program, analyzed: bool) -> Self {
        let (stats, strings, imports, overview_lines) = compute_reverse_cache_bundle(prog);
        Self {
            key: reverse_cache_key(prog, analyzed),
            stats,
            strings,
            imports,
            overview_key: pane_cache_key(prog),
            overview_lines,
        }
    }
}

/// Precomputed tool pane caches (Entropy, Relocations, Defined Strings, Defined Data).
#[derive(Clone)]
pub(crate) struct PaneCacheBundle {
    pub key: PaneCacheKey,
    pub entropy: Vec<PaneLine>,
    pub relocs: Vec<PaneLine>,
    pub strings: Vec<PaneLine>,
    pub data: Vec<PaneLine>,
}

impl PaneCacheBundle {
    pub(crate) fn compute(prog: &Program) -> Self {
        Self {
            key: pane_cache_key(prog),
            entropy: entropy_lines(prog),
            relocs: relocation_lines(prog),
            strings: defined_string_lines(prog),
            data: defined_data_lines(prog),
        }
    }
}

/// Action to execute automatically on the UI thread once a background binary load completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PostLoadAction {
    #[default]
    None,
    AutoAnalyze,
    OpenAnalyzeDialog,
    GpuBatchDecompile,
}

/// High-level background work requests emitted by `gpui_click::perform` when
/// running inside the live GPUI window (`arm_os == true`).
#[derive(Debug, Clone)]
pub(crate) enum PendingJobRequest {
    StartAnalysis {
        names: Vec<String>,
        use_gpu: bool,
        /// When true, leave `analyzed` as-is unless full analysis (e.g. string extraction).
        mark_analyzed: bool,
        /// Optional left tab to focus after completion (e.g. `"strings"`).
        focus_left_tab: Option<String>,
        /// When true, automatically open `Dialog::Gpu` and start GPU Batch Decompile after completion.
        gpu_batch_after: bool,
    },
    CancelAnalysis,
    LoadPath {
        path: PathBuf,
        label: String,
        run_decomp: bool,
        auto_analyze: bool,
    },
    LoadProjectFile {
        file_id: String,
        post_action: PostLoadAction,
    },
    ImportProjectFiles {
        paths: Vec<PathBuf>,
    },
    Decompile {
        va: u64,
        engine: DecompEngine,
        force: bool,
    },
    StartGpuBatch {
        max_bytes: usize,
        max_functions: Option<usize>,
    },
    CancelGpuBatch,
    RunSearch {
        kind: SearchJobKind,
    },
    CancelSearch,
    RefreshDefend {
        include_ifaces: bool,
    },
    RefreshDebugTargets,
    DebugWaitStop {
        session_id: String,
        timeout_ms: u64,
    },
}

// ---------------------------------------------------------------------------
// 1. Background Auto Analysis Worker
// ---------------------------------------------------------------------------

/// Live snapshot displayed by the GPUI Analysis Status Bar while running.
#[derive(Debug, Clone)]
pub(crate) struct AnalysisProgressSnapshot {
    #[allow(dead_code)]
    pub job_id: u64,
    pub file_label: String,
    pub total_stages: usize,
    pub completed_stages: usize,
    pub current_stage_index: usize,
    pub current_analyzer: String,
    #[allow(dead_code)]
    pub detail: String,
    pub use_gpu: bool,
    pub mark_analyzed: bool,
    pub focus_left_tab: Option<String>,
    pub gpu_batch_after: bool,
    pub functions_found: usize,
    pub strings_found: usize,
    pub xrefs_found: usize,
    #[allow(dead_code)]
    pub rtti_found: usize,
    pub finalizing: bool,
    pub cancelling: bool,
    pub started_at: Instant,
    #[allow(dead_code)]
    pub worker_thread: Option<ThreadId>,
}

impl AnalysisProgressSnapshot {
    pub(crate) fn elapsed_secs(&self) -> f32 {
        self.started_at.elapsed().as_secs_f32()
    }

    pub(crate) fn fraction(&self) -> f32 {
        if self.total_stages == 0 {
            return 1.0;
        }
        if self.finalizing {
            return 0.96;
        }
        (self.completed_stages as f32 / self.total_stages as f32).clamp(0.0, 1.0)
    }

    pub(crate) fn stage_label(&self) -> String {
        let elapsed = self.elapsed_secs();
        let total = self.total_stages.max(1);
        let step = (self.current_stage_index + 1).min(total);
        if self.cancelling {
            return format!(
                "Cancelling after {}… ({elapsed:.1}s)",
                self.current_analyzer
            );
        }
        if self.finalizing {
            return format!(
                "{total}/{total} · Finalizing caches & decompiler · {elapsed:.1}s"
            );
        }
        let mut s = format!(
            "{step}/{total} · {} · {elapsed:.1}s",
            self.current_analyzer
        );
        if self.functions_found > 0 || self.strings_found > 0 || self.xrefs_found > 0 {
            s.push_str(&format!(
                " · {} fn · {} str · {} xref",
                self.functions_found, self.strings_found, self.xrefs_found
            ));
        }
        if self.use_gpu {
            s.push_str(" · GPU");
        }
        s
    }
}

/// Streaming progress and completion messages from the analysis worker thread.
pub(crate) enum AnalysisMsg {
    StageStarted {
        job_id: u64,
        index: usize,
        total: usize,
        analyzer_name: String,
        worker_thread: ThreadId,
    },
    StageFinished {
        job_id: u64,
        index: usize,
        #[allow(dead_code)]
        total: usize,
        analyzer_name: String,
        detail: String,
        #[allow(dead_code)]
        outputs_count: usize,
        functions_found: usize,
        strings_found: usize,
        xrefs_found: usize,
        rtti_found: usize,
        worker_thread: ThreadId,
    },
    Finalizing {
        job_id: u64,
        detail: String,
    },
    Finished {
        job_id: u64,
        program: Arc<Program>,
        #[allow(dead_code)]
        analyzers_run: Vec<String>,
        outputs_count: usize,
        use_gpu: bool,
        reverse_cache: ReverseCacheBundle,
        pane_cache: PaneCacheBundle,
        decomp_record: Option<DecompRecord>,
        elapsed_ms: u64,
        #[allow(dead_code)]
        worker_thread: ThreadId,
        saved_to_project: bool,
    },
    Cancelled {
        job_id: u64,
        completed_stages: usize,
        total_stages: usize,
        partial_program: Option<Arc<Program>>,
        reverse_cache: Option<ReverseCacheBundle>,
        elapsed_ms: u64,
        #[allow(dead_code)]
        worker_thread: ThreadId,
    },
    Error {
        job_id: u64,
        error: String,
        elapsed_ms: u64,
        #[allow(dead_code)]
        worker_thread: ThreadId,
    },
}

/// Request parameters for spawning a background Auto Analysis job.
pub(crate) struct AnalysisJobSpec {
    pub job_id: u64,
    pub program: Arc<Program>,
    pub names: Vec<String>,
    pub use_gpu: bool,
    pub mark_analyzed: bool,
    pub focus_left_tab: Option<String>,
    pub gpu_batch_after: bool,
    pub focus_va: Option<u64>,
    pub decomp_engine: DecompEngine,
    pub project_save: Option<(Project, String, DecodeUiOpts)>,
}

/// Active background Auto Analysis job handle owned by the GPUI shell.
pub(crate) struct AnalysisJobHandle {
    pub snapshot: AnalysisProgressSnapshot,
    pub cancel: Arc<AtomicBool>,
    pub rx: Receiver<AnalysisMsg>,
}

impl AnalysisJobHandle {
    pub(crate) fn spawn(spec: AnalysisJobSpec) -> Result<Self, String> {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel::<AnalysisMsg>();

        let file_label = spec.program.name.clone();
        let total_stages = spec.names.len();
        let first_name = spec
            .names
            .first()
            .cloned()
            .unwrap_or_else(|| "Initializing…".into());
        let initial_fn = spec.program.analysis.functions.len();
        let initial_xref = spec.program.analysis.references.len();
        let initial_rtti = spec.program.rtti.classes.len();
        let started_at = Instant::now();

        let job_id = spec.job_id;
        let use_gpu = spec.use_gpu;
        let mark_analyzed = spec.mark_analyzed;
        let focus_left_tab = spec.focus_left_tab.clone();
        let gpu_batch_after = spec.gpu_batch_after;

        std::thread::Builder::new()
            .name("ghidrust-gpui-analysis".into())
            .spawn(move || {
                run_analysis_worker(spec, cancel_worker, tx);
            })
            .map_err(|e| format!("failed to spawn analysis worker: {e}"))?;

        Ok(Self {
            snapshot: AnalysisProgressSnapshot {
                job_id,
                file_label,
                total_stages,
                completed_stages: 0,
                current_stage_index: 0,
                current_analyzer: first_name,
                detail: String::new(),
                use_gpu,
                mark_analyzed,
                focus_left_tab,
                gpu_batch_after,
                functions_found: initial_fn,
                strings_found: 0,
                xrefs_found: initial_xref,
                rtti_found: initial_rtti,
                finalizing: false,
                cancelling: false,
                started_at,
                worker_thread: None,
            },
            cancel,
            rx,
        })
    }

    pub(crate) fn request_cancel(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.snapshot.cancelling = true;
    }

    pub(crate) fn drain_messages(&self) -> Result<Vec<AnalysisMsg>, String> {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(msg) => out.push(msg),
                Err(TryRecvError::Empty) => return Ok(out),
                Err(TryRecvError::Disconnected) => {
                    if out.is_empty() {
                        return Err("analysis worker disconnected unexpectedly".into());
                    }
                    return Ok(out);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn recv_blocking(&self) -> Result<AnalysisMsg, RecvError> {
        self.rx.recv()
    }
}

fn run_analysis_worker(
    spec: AnalysisJobSpec,
    cancel: Arc<AtomicBool>,
    tx: mpsc::Sender<AnalysisMsg>,
) {
    let worker_thread = std::thread::current().id();
    let started = Instant::now();
    let job_id = spec.job_id;
    let total = spec.names.len();

    if cancel.load(Ordering::Relaxed) {
        let _ = tx.send(AnalysisMsg::Cancelled {
            job_id,
            completed_stages: 0,
            total_stages: total,
            partial_program: None,
            reverse_cache: None,
            elapsed_ms: started.elapsed().as_millis() as u64,
            worker_thread,
        });
        return;
    }

    // Clone Program ON the worker thread so the UI thread never stalls copying large images
    // and keeps displaying Listing / Sections interactively while analysis runs.
    let mut prog = (*spec.program).clone();
    let mut strings_found = 0usize;
    let mut outputs_count = 0usize;
    let mut completed_stages = 0usize;

    for (index, name) in spec.names.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            set_preferred_bulk_mode(BulkScanMode::ParallelCpu);
            let (partial_program, reverse_cache) = if completed_stages > 0 {
                let cache = ReverseCacheBundle::compute(&prog, false);
                (Some(Arc::new(prog)), Some(cache))
            } else {
                (None, None)
            };
            let _ = tx.send(AnalysisMsg::Cancelled {
                job_id,
                completed_stages,
                total_stages: total,
                partial_program,
                reverse_cache,
                elapsed_ms: started.elapsed().as_millis() as u64,
                worker_thread,
            });
            return;
        }

        let _ = tx.send(AnalysisMsg::StageStarted {
            job_id,
            index,
            total,
            analyzer_name: name.clone(),
            worker_thread,
        });

        let gpu = spec.use_gpu && analyzer_supports_gpu(name);
        let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_analyzers_opts(&mut prog, &[name.as_str()], gpu)
        }));

        match step {
            Ok(Ok(report)) => {
                completed_stages = index + 1;
                outputs_count += report.results.len();
                let mut detail_parts = Vec::new();
                for r in &report.results {
                    if let Some(ref s) = r.strings {
                        strings_found += s.len();
                    }
                    if !r.message.is_empty() {
                        detail_parts.push(r.message.clone());
                    }
                }
                let detail = detail_parts.join(" · ");
                let _ = tx.send(AnalysisMsg::StageFinished {
                    job_id,
                    index,
                    total,
                    analyzer_name: name.clone(),
                    detail,
                    outputs_count,
                    functions_found: prog.analysis.functions.len(),
                    strings_found,
                    xrefs_found: prog.analysis.references.len(),
                    rtti_found: prog.rtti.classes.len(),
                    worker_thread,
                });
            }
            Ok(Err(e)) => {
                set_preferred_bulk_mode(BulkScanMode::ParallelCpu);
                let _ = tx.send(AnalysisMsg::Error {
                    job_id,
                    error: e.to_string(),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    worker_thread,
                });
                return;
            }
            Err(_) => {
                set_preferred_bulk_mode(BulkScanMode::ParallelCpu);
                let _ = tx.send(AnalysisMsg::Error {
                    job_id,
                    error: format!(
                        "analyzer '{name}' panicked (GPU/validation); try again with GPU off"
                    ),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    worker_thread,
                });
                return;
            }
        }
    }

    if cancel.load(Ordering::Relaxed) {
        set_preferred_bulk_mode(BulkScanMode::ParallelCpu);
        let cache = ReverseCacheBundle::compute(&prog, false);
        let _ = tx.send(AnalysisMsg::Cancelled {
            job_id,
            completed_stages,
            total_stages: total,
            partial_program: Some(Arc::new(prog)),
            reverse_cache: Some(cache),
            elapsed_ms: started.elapsed().as_millis() as u64,
            worker_thread,
        });
        return;
    }

    let _ = tx.send(AnalysisMsg::Finalizing {
        job_id,
        detail: "Building navigator caches and decompiling entry…".into(),
    });

    // Compute Reverse + Pane caches AND initial Stage-1 decompile OFF the UI thread so the
    // completion transition is instantaneous with zero UI hitch.
    let reverse_cache = ReverseCacheBundle::compute(&prog, spec.mark_analyzed);
    let pane_cache = PaneCacheBundle::compute(&prog);
    let target_va = spec
        .focus_va
        .or(prog.entry)
        .or_else(|| prog.sections.first().map(|s| s.va))
        .unwrap_or(prog.image_base);
    let decomp_record = decompile_with_engine(&prog, target_va, spec.decomp_engine).ok();

    let mut saved_to_project = false;
    if let Some((project, active_id, decode_opts)) = spec.project_save {
        let engine_opts = decode_opts.to_engine_opts();
        let max_n = decode_opts.max_insns.clamp(8, 512);
        let listing = disassemble_range_ex_opts(
            &prog,
            target_va,
            max_n,
            decode_opts.skip_bad,
            decode_opts.walk_mode.to_disasm_mode(),
            None,
            Some(&engine_opts),
        )
        .map(|r| r.insns)
        .unwrap_or_default();
        if project
            .save_program_results(&active_id, &prog, &listing, &spec.names)
            .is_ok()
        {
            saved_to_project = true;
        }
    }

    set_preferred_bulk_mode(BulkScanMode::ParallelCpu);

    let _ = tx.send(AnalysisMsg::Finished {
        job_id,
        program: Arc::new(prog),
        analyzers_run: spec.names,
        outputs_count,
        use_gpu: spec.use_gpu,
        reverse_cache,
        pane_cache,
        decomp_record,
        elapsed_ms: started.elapsed().as_millis() as u64,
        worker_thread,
        saved_to_project,
    });
}

// ---------------------------------------------------------------------------
// 2. Background Binary Loading & Project Import Worker
// ---------------------------------------------------------------------------

pub(crate) enum LoadKind {
    Path {
        path: PathBuf,
        label: String,
        run_decomp: bool,
        auto_analyze: bool,
    },
    ProjectFile {
        project: Project,
        file_id: String,
        post_action: PostLoadAction,
    },
    ImportProjectFiles {
        project: Project,
        paths: Vec<PathBuf>,
    },
}

pub(crate) enum LoadMsg {
    Finished {
        job_id: u64,
        program: Arc<Program>,
        binary_path: Option<PathBuf>,
        updated_project: Option<Project>,
        has_saved_analysis: bool,
        post_action: PostLoadAction,
        source_label: String,
        imported: bool,
        run_decomp: bool,
        reverse_cache: ReverseCacheBundle,
        decomp_record: Option<DecompRecord>,
        #[allow(dead_code)]
        elapsed_ms: u64,
        #[allow(dead_code)]
        worker_thread: ThreadId,
    },
    Cancelled {
        job_id: u64,
    },
    Error {
        job_id: u64,
        error: String,
    },
}

pub(crate) struct LoadJobHandle {
    pub job_id: u64,
    pub label: String,
    pub post_action: PostLoadAction,
    pub started_at: Instant,
    pub cancel: Arc<AtomicBool>,
    pub rx: Receiver<LoadMsg>,
}

impl LoadJobHandle {
    pub(crate) fn spawn(
        job_id: u64,
        label: String,
        kind: LoadKind,
        decomp_engine: DecompEngine,
    ) -> Result<Self, String> {
        let post_action = match &kind {
            LoadKind::Path { auto_analyze, .. } => {
                if *auto_analyze {
                    PostLoadAction::AutoAnalyze
                } else {
                    PostLoadAction::None
                }
            }
            LoadKind::ProjectFile { post_action, .. } => *post_action,
            LoadKind::ImportProjectFiles { .. } => PostLoadAction::None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel::<LoadMsg>();
        let started_at = Instant::now();

        std::thread::Builder::new()
            .name("ghidrust-gpui-loader".into())
            .spawn(move || {
                run_load_worker(job_id, kind, decomp_engine, cancel_worker, tx);
            })
            .map_err(|e| format!("failed to spawn loader worker: {e}"))?;

        Ok(Self {
            job_id,
            label,
            post_action,
            started_at,
            cancel,
            rx,
        })
    }

    pub(crate) fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub(crate) fn try_recv(&self) -> Result<Option<LoadMsg>, String> {
        match self.rx.try_recv() {
            Ok(m) => Ok(Some(m)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("loader worker disconnected".into()),
        }
    }

    #[cfg(test)]
    pub(crate) fn recv_blocking(&self) -> Result<LoadMsg, RecvError> {
        self.rx.recv()
    }
}

fn run_load_worker(
    job_id: u64,
    kind: LoadKind,
    decomp_engine: DecompEngine,
    cancel: Arc<AtomicBool>,
    tx: mpsc::Sender<LoadMsg>,
) {
    let worker_thread = std::thread::current().id();
    let started = Instant::now();

    if cancel.load(Ordering::Relaxed) {
        let _ = tx.send(LoadMsg::Cancelled { job_id });
        return;
    }

    let loaded: Result<
        (
            Program,
            Option<PathBuf>,
            Option<Project>,
            bool,
            PostLoadAction,
            String,
            bool,
            bool,
        ),
        String,
    > = match kind {
        LoadKind::Path {
            path,
            label,
            run_decomp,
            auto_analyze,
        } => load_path(&path)
            .map(|prog| {
                (
                    prog,
                    Some(path),
                    None,
                    false,
                    if auto_analyze {
                        PostLoadAction::AutoAnalyze
                    } else {
                        PostLoadAction::None
                    },
                    label,
                    false,
                    run_decomp,
                )
            })
            .map_err(|e| format!("Cannot load: {e}")),
        LoadKind::ProjectFile {
            mut project,
            file_id,
            post_action,
        } => {
            if let Err(e) = project.set_active(&file_id) {
                Err(format!("error: {e}"))
            } else if let Some(entry) = project
                .meta
                .files
                .iter()
                .find(|f| f.id == file_id)
                .cloned()
            {
                let bin = project.binary_path(&entry);
                match project.load_program_with_results(&entry) {
                    Ok((prog, saved)) => Ok((
                        prog,
                        Some(bin),
                        Some(project),
                        saved.is_some(),
                        post_action,
                        String::new(),
                        false,
                        false,
                    )),
                    Err(e) => Err(format!("error: {e}")),
                }
            } else {
                Err("unknown file".into())
            }
        }
        LoadKind::ImportProjectFiles { mut project, paths } => {
            let mut last = None;
            for path in paths {
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(LoadMsg::Cancelled { job_id });
                    return;
                }
                match project.import_file(&path) {
                    Ok(entry) => {
                        let bin = project.binary_path(&entry);
                        match project.load_program_with_results(&entry) {
                            Ok((prog, saved)) => {
                                last = Some((prog, bin, saved.is_some()));
                            }
                            Err(e) => {
                                let _ = tx.send(LoadMsg::Error {
                                    job_id,
                                    error: format!("error: {e}"),
                                });
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(LoadMsg::Error {
                            job_id,
                            error: format!("error: {e}"),
                        });
                        return;
                    }
                }
            }
            match last {
                Some((prog, bin, has_saved)) => Ok((
                    prog,
                    Some(bin),
                    Some(project),
                    has_saved,
                    PostLoadAction::None,
                    String::new(),
                    true,
                    false,
                )),
                None => Err("Import cancelled".into()),
            }
        }
    };

    if cancel.load(Ordering::Relaxed) {
        let _ = tx.send(LoadMsg::Cancelled { job_id });
        return;
    }

    match loaded {
        Ok((
            prog,
            binary_path,
            updated_project,
            has_saved_analysis,
            post_action,
            source_label,
            imported,
            run_decomp,
        )) => {
            let reverse_cache = ReverseCacheBundle::compute(&prog, has_saved_analysis);
            let entry_va = prog
                .entry
                .or_else(|| prog.sections.first().map(|s| s.va))
                .unwrap_or(prog.image_base);
            let decomp_record = if run_decomp {
                decompile_with_engine(&prog, entry_va, decomp_engine).ok()
            } else {
                None
            };
            if cancel.load(Ordering::Relaxed) {
                let _ = tx.send(LoadMsg::Cancelled { job_id });
                return;
            }
            let _ = tx.send(LoadMsg::Finished {
                job_id,
                program: Arc::new(prog),
                binary_path,
                updated_project,
                has_saved_analysis,
                post_action,
                source_label,
                imported,
                run_decomp,
                reverse_cache,
                decomp_record,
                elapsed_ms: started.elapsed().as_millis() as u64,
                worker_thread,
            });
        }
        Err(error) => {
            let _ = tx.send(LoadMsg::Error { job_id, error });
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Background Decompilation Worker (Generation-Guarded)
// ---------------------------------------------------------------------------

pub(crate) enum DecompMsg {
    Done {
        program_gen: u64,
        decomp_gen: u64,
        record: DecompRecord,
        #[allow(dead_code)]
        elapsed_ms: u64,
        #[allow(dead_code)]
        worker_thread: ThreadId,
    },
    Error {
        program_gen: u64,
        decomp_gen: u64,
        entry_va: u64,
        error: String,
    },
}

pub(crate) struct DecompJobHandle {
    #[allow(dead_code)]
    pub program_gen: u64,
    #[allow(dead_code)]
    pub decomp_gen: u64,
    pub entry_va: u64,
    pub fn_name: String,
    pub engine: DecompEngine,
    pub started_at: Instant,
    pub rx: Receiver<DecompMsg>,
}

impl DecompJobHandle {
    pub(crate) fn spawn(
        program_gen: u64,
        decomp_gen: u64,
        program: Arc<Program>,
        va: u64,
        engine: DecompEngine,
    ) -> Result<Self, String> {
        let entry_va = decompile_entry_for_va(&program, va);
        let (_, fn_name, _) = crate::gpui_panes::active_function_info(&program, entry_va);
        let (tx, rx) = mpsc::channel::<DecompMsg>();
        let started_at = Instant::now();

        std::thread::Builder::new()
            .name("ghidrust-gpui-decomp".into())
            .spawn(move || {
                let worker_thread = std::thread::current().id();
                let started = Instant::now();
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    decompile_with_engine(&program, entry_va, engine)
                }));
                match res {
                    Ok(Ok(record)) => {
                        let _ = tx.send(DecompMsg::Done {
                            program_gen,
                            decomp_gen,
                            record,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            worker_thread,
                        });
                    }
                    Ok(Err(error)) => {
                        let _ = tx.send(DecompMsg::Error {
                            program_gen,
                            decomp_gen,
                            entry_va,
                            error,
                        });
                    }
                    Err(_) => {
                        let _ = tx.send(DecompMsg::Error {
                            program_gen,
                            decomp_gen,
                            entry_va,
                            error: "decompiler panicked on this function".into(),
                        });
                    }
                }
            })
            .map_err(|e| format!("failed to spawn decompiler worker: {e}"))?;

        Ok(Self {
            program_gen,
            decomp_gen,
            entry_va,
            fn_name,
            engine,
            started_at,
            rx,
        })
    }

    pub(crate) fn try_recv(&self) -> Result<Option<DecompMsg>, String> {
        match self.rx.try_recv() {
            Ok(m) => Ok(Some(m)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("decompiler worker disconnected".into()),
        }
    }

    #[cfg(test)]
    pub(crate) fn recv_blocking(&self) -> Result<DecompMsg, RecvError> {
        self.rx.recv()
    }
}

// ---------------------------------------------------------------------------
// 4. Background Pane & Reverse Cache Worker
// ---------------------------------------------------------------------------

pub(crate) struct CacheResult {
    pub program_gen: u64,
    pub reverse: Option<ReverseCacheBundle>,
    pub pane: Option<PaneCacheBundle>,
    #[allow(dead_code)]
    pub worker_thread: ThreadId,
}

pub(crate) struct CacheJobHandle {
    #[allow(dead_code)]
    pub program_gen: u64,
    pub want_reverse: bool,
    pub want_pane: bool,
    pub started_at: Instant,
    pub rx: Receiver<CacheResult>,
}

impl CacheJobHandle {
    pub(crate) fn spawn(
        program_gen: u64,
        program: Arc<Program>,
        analyzed: bool,
        want_reverse: bool,
        want_pane: bool,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<CacheResult>();
        let started_at = Instant::now();

        std::thread::Builder::new()
            .name("ghidrust-gpui-cache".into())
            .spawn(move || {
                let worker_thread = std::thread::current().id();
                let reverse = if want_reverse {
                    Some(ReverseCacheBundle::compute(&program, analyzed))
                } else {
                    None
                };
                let pane = if want_pane {
                    Some(PaneCacheBundle::compute(&program))
                } else {
                    None
                };
                let _ = tx.send(CacheResult {
                    program_gen,
                    reverse,
                    pane,
                    worker_thread,
                });
            })
            .map_err(|e| format!("failed to spawn cache worker: {e}"))?;

        Ok(Self {
            program_gen,
            want_reverse,
            want_pane,
            started_at,
            rx,
        })
    }

    pub(crate) fn try_recv(&self) -> Result<Option<CacheResult>, String> {
        match self.rx.try_recv() {
            Ok(m) => Ok(Some(m)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("cache worker disconnected".into()),
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Background Whole-Binary Search / Scan Worker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) enum SearchJobKind {
    Memory {
        query: String,
    },
    Text {
        query: String,
        case_insensitive: bool,
        listing_va: u64,
        decode: DecodeUiOpts,
    },
    Strings,
    CryptConstants,
    RecoveredStrings,
    CryptoCapabilities,
    AddressTables,
    Checksum,
    Il2CppStubs,
    DirectXrefs {
        va: u64,
        decode: DecodeUiOpts,
    },
}

impl SearchJobKind {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            SearchJobKind::Memory { .. } => "Memory search",
            SearchJobKind::Text { .. } => "Program text search",
            SearchJobKind::Strings => "String scan",
            SearchJobKind::CryptConstants => "Crypto constant scan",
            SearchJobKind::RecoveredStrings => "Obfuscated string recovery",
            SearchJobKind::CryptoCapabilities => "Crypto capability scan",
            SearchJobKind::AddressTables => "Address table scan",
            SearchJobKind::Checksum => "Checksum",
            SearchJobKind::Il2CppStubs => "IL2CPP stub scan",
            SearchJobKind::DirectXrefs { .. } => "Direct reference scan",
        }
    }

    pub(crate) fn target_tool(&self) -> &'static str {
        match self {
            SearchJobKind::Strings => "strings",
            SearchJobKind::Checksum
            | SearchJobKind::Il2CppStubs
            | SearchJobKind::DirectXrefs { .. } => "hits",
            _ => "search",
        }
    }

    pub(crate) fn last_search_tag(&self) -> Option<&'static str> {
        match self {
            SearchJobKind::Memory { .. } => Some("memory"),
            SearchJobKind::Text { .. } => Some("text"),
            _ => None,
        }
    }
}

pub(crate) struct SearchResult {
    pub program_gen: u64,
    pub search_gen: u64,
    pub tool: &'static str,
    pub last_search: Option<&'static str>,
    pub hits: Vec<String>,
    pub status: String,
    #[allow(dead_code)]
    pub worker_thread: ThreadId,
}

pub(crate) struct SearchJobHandle {
    #[allow(dead_code)]
    pub program_gen: u64,
    #[allow(dead_code)]
    pub search_gen: u64,
    pub label: &'static str,
    pub started_at: Instant,
    pub cancel: Arc<AtomicBool>,
    pub rx: Receiver<SearchResult>,
}

impl SearchJobHandle {
    pub(crate) fn spawn(
        program_gen: u64,
        search_gen: u64,
        program: Arc<Program>,
        kind: SearchJobKind,
    ) -> Result<Self, String> {
        let label = kind.label();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel::<SearchResult>();
        let started_at = Instant::now();

        std::thread::Builder::new()
            .name("ghidrust-gpui-search".into())
            .spawn(move || {
                let worker_thread = std::thread::current().id();
                if cancel_worker.load(Ordering::Relaxed) {
                    return;
                }
                let tool = kind.target_tool();
                let last_search = kind.last_search_tag();
                let (hits, status) = run_search_work(&program, &kind);
                if cancel_worker.load(Ordering::Relaxed) {
                    return;
                }
                let _ = tx.send(SearchResult {
                    program_gen,
                    search_gen,
                    tool,
                    last_search,
                    hits,
                    status,
                    worker_thread,
                });
            })
            .map_err(|e| format!("failed to spawn search worker: {e}"))?;

        Ok(Self {
            program_gen,
            search_gen,
            label,
            started_at,
            cancel,
            rx,
        })
    }

    pub(crate) fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub(crate) fn try_recv(&self) -> Result<Option<SearchResult>, String> {
        match self.rx.try_recv() {
            Ok(m) => Ok(Some(m)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("search worker disconnected".into()),
        }
    }

    #[cfg(test)]
    pub(crate) fn recv_blocking(&self) -> Result<SearchResult, RecvError> {
        self.rx.recv()
    }
}

fn run_search_work(prog: &Program, kind: &SearchJobKind) -> (Vec<String>, String) {
    match kind {
        SearchJobKind::Memory { query } => match search_memory_lines(Some(prog), query) {
            Ok((hits, status)) => (hits, status),
            Err(e) => (Vec::new(), e),
        },
        SearchJobKind::Text {
            query,
            case_insensitive,
            listing_va,
            decode,
        } => {
            let opts = decode.to_engine_opts();
            let n = decode.max_insns.clamp(8, 512);
            let listing = disassemble_range_ex_opts(
                prog,
                *listing_va,
                n,
                decode.skip_bad,
                decode.walk_mode.to_disasm_mode(),
                None,
                Some(&opts),
            )
            .map(|res| res.insns)
            .unwrap_or_default();
            match search_text_lines(Some(prog), &listing, query, *case_insensitive) {
                Ok((hits, status)) => (hits, status),
                Err(e) => (Vec::new(), e),
            }
        }
        SearchJobKind::Strings => {
            let found = scan_ascii_strings(prog, 4);
            let n = found.len();
            let hits = found
                .iter()
                .take(80)
                .map(|s| format!("{:#x} {} {}", s.va, s.encoding, s.value))
                .collect();
            (hits, format!("Strings: {n}"))
        }
        SearchJobKind::CryptConstants => {
            let found = scan_crypt_constants(prog);
            let n = found.len();
            let hits = found
                .iter()
                .take(80)
                .map(|hit| format!("{:#x} {} {}", hit.va, hit.algorithm, hit.constant))
                .collect();
            (hits, format!("Crypto constants: {n}"))
        }
        SearchJobKind::RecoveredStrings => {
            let found = recover_obfuscated_strings(prog, &RecoverStringsOpts::default());
            let n = found.len();
            let hits = found
                .iter()
                .take(80)
                .map(|hit| format!("{:#x} {}", hit.va, hit.value))
                .collect();
            (hits, format!("Recovered strings: {n}"))
        }
        SearchJobKind::CryptoCapabilities => {
            let found = scan_crypto_capabilities(prog, None);
            let n = found.len();
            let hits = found
                .iter()
                .take(80)
                .map(|hit| format!("{} {} {}", hit.tag, hit.capability, hit.evidence))
                .collect();
            (hits, format!("Crypto capabilities: {n}"))
        }
        SearchJobKind::AddressTables => {
            let found = address_table_hits(prog);
            let n = found.len();
            let hits = found
                .iter()
                .take(80)
                .map(|hit| {
                    let va = hit.va.map(|v| format!("{v:#x} ")).unwrap_or_default();
                    format!("{va}{}", hit.text)
                })
                .collect();
            (hits, format!("Address tables: {n}"))
        }
        SearchJobKind::Checksum => {
            let bytes: Vec<u8> = prog
                .blocks
                .iter()
                .flat_map(|b| b.bytes.iter().copied())
                .collect();
            let report = report_for(prog.name.clone(), &bytes);
            let line = format!(
                "{} len {} crc32 {:08x} adler32 {:08x}",
                report.target, report.len, report.crc32, report.adler32
            );
            (vec![line.clone()], line)
        }
        SearchJobKind::Il2CppStubs => {
            let stubs = ghidrust_il2cpp::find_resolve_stubs(prog, 64);
            let n = stubs.len();
            let hits = stubs
                .iter()
                .take(40)
                .map(|stub| {
                    format!(
                        "{:#x} {}",
                        stub.entry,
                        stub.icall_name.as_deref().unwrap_or("")
                    )
                })
                .collect();
            (hits, format!("IL2CPP stubs: {n}"))
        }
        SearchJobKind::DirectXrefs { va, decode } => {
            let opts = decode.to_engine_opts();
            let n = decode.max_insns.clamp(8, 512);
            let listing = disassemble_range_ex_opts(
                prog,
                *va,
                n,
                decode.skip_bad,
                decode.walk_mode.to_disasm_mode(),
                None,
                Some(&opts),
            )
            .map(|res| res.insns)
            .unwrap_or_default();
            let found = xrefs_to(prog, *va, Some(&listing));
            let count = found.len();
            let hits = found
                .iter()
                .take(80)
                .map(|x| format!("{:#x} {} → {:#x} {}", x.from, x.kind, x.to, x.preview))
                .collect();
            (hits, format!("{count} direct reference(s) to {va:#x}"))
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Background Debugger Process-List & Wait-Stop Worker
// ---------------------------------------------------------------------------

pub(crate) enum DebugJobMsg {
    ProcessList(Result<Vec<ProcessInfo>, String>),
    WaitStop(Result<WaitResult, String>),
}

pub(crate) struct DebugJobHandle {
    #[allow(dead_code)]
    pub label: &'static str,
    pub rx: Receiver<DebugJobMsg>,
}

impl DebugJobHandle {
    pub(crate) fn spawn_process_list() -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("ghidrust-gpui-dbg-procs".into())
            .spawn(move || {
                let _ = tx.send(DebugJobMsg::ProcessList(process_list()));
            })
            .map_err(|e| format!("failed to spawn debugger worker: {e}"))?;
        Ok(Self {
            label: "Refreshing process list",
            rx,
        })
    }

    pub(crate) fn spawn_wait_stop(session_id: String, timeout_ms: u64) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("ghidrust-gpui-dbg-wait".into())
            .spawn(move || {
                let _ = tx.send(DebugJobMsg::WaitStop(process_wait(&session_id, timeout_ms)));
            })
            .map_err(|e| format!("failed to spawn debugger wait worker: {e}"))?;
        Ok(Self {
            label: "Waiting for stop event",
            rx,
        })
    }

    pub(crate) fn try_recv(&self) -> Result<Option<DebugJobMsg>, String> {
        match self.rx.try_recv() {
            Ok(m) => Ok(Some(m)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err("debugger worker disconnected".into()),
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Background GPU Batch Decompile Worker (Streaming + Cooperative Cancel)
// ---------------------------------------------------------------------------

/// Live progress snapshot displayed in the GPU Decompile panel, Reverse header,
/// and bottom status bar while batch GPU decompile runs off the UI thread.
#[derive(Debug, Clone)]
pub(crate) struct GpuBatchProgressSnapshot {
    pub job_id: u64,
    #[allow(dead_code)]
    pub program_gen: u64,
    pub binary_name: String,
    pub total_functions: usize,
    pub completed_functions: usize,
    pub last_function_name: String,
    #[allow(dead_code)]
    pub last_function_va: u64,
    pub cancelling: bool,
    pub started_at: Instant,
    pub backend: ghidrust_decomp::GpuBackendInfo,
    #[allow(dead_code)]
    pub worker_thread: Option<ThreadId>,
}

impl GpuBatchProgressSnapshot {
    pub(crate) fn elapsed_secs(&self) -> f32 {
        self.started_at.elapsed().as_secs_f32()
    }

    pub(crate) fn fraction(&self) -> f32 {
        if self.total_functions == 0 {
            return 0.0;
        }
        (self.completed_functions as f32 / self.total_functions as f32).clamp(0.0, 1.0)
    }

    pub(crate) fn progress_label(&self) -> String {
        let secs = self.elapsed_secs();
        let done = self.completed_functions.min(self.total_functions);
        let total = self.total_functions.max(1);
        if self.cancelling {
            format!("Cancelling GPU Batch · {done}/{total} functions · {secs:.1}s")
        } else {
            format!("GPU Batch · {done}/{total} functions · {secs:.1}s")
        }
    }
}

pub(crate) enum GpuBatchMsg {
    Started {
        #[allow(dead_code)]
        job_id: u64,
        total_functions: usize,
        backend: ghidrust_decomp::GpuBackendInfo,
        worker_thread: ThreadId,
    },
    FunctionDone {
        #[allow(dead_code)]
        job_id: u64,
        program_gen: u64,
        completed: usize,
        total: usize,
        record: DecompRecord,
    },
    Finished {
        job_id: u64,
        program_gen: u64,
        report: ghidrust_decomp::GpuDecompileBatchReport,
        records: Vec<DecompRecord>,
        #[allow(dead_code)]
        worker_thread: ThreadId,
    },
    Error {
        #[allow(dead_code)]
        job_id: u64,
        #[allow(dead_code)]
        program_gen: u64,
        error: String,
    },
}

pub(crate) struct GpuBatchJobHandle {
    pub snapshot: GpuBatchProgressSnapshot,
    cancel: Arc<AtomicBool>,
    rx: Receiver<GpuBatchMsg>,
}

impl GpuBatchJobHandle {
    pub(crate) fn spawn(
        job_id: u64,
        program_gen: u64,
        program: Arc<Program>,
        max_bytes: usize,
        max_functions: Option<usize>,
    ) -> Result<Self, String> {
        let total_estimate =
            ghidrust_decomp::discover_gpu_batch_targets(&program, max_functions).len();
        let binary_name = program.name.clone();
        let started_at = Instant::now();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel::<GpuBatchMsg>();

        std::thread::Builder::new()
            .name("ghidrust-gpui-gpu-batch".into())
            .spawn(move || {
                run_gpu_batch_worker(
                    job_id,
                    program_gen,
                    program,
                    max_bytes,
                    max_functions,
                    cancel_worker,
                    tx,
                );
            })
            .map_err(|e| format!("failed to spawn GPU batch worker: {e}"))?;

        Ok(Self {
            snapshot: GpuBatchProgressSnapshot {
                job_id,
                program_gen,
                binary_name,
                total_functions: total_estimate,
                completed_functions: 0,
                last_function_name: String::new(),
                last_function_va: 0,
                cancelling: false,
                started_at,
                backend: ghidrust_decomp::GpuBackendInfo::cpu_fallback("probing backend…"),
                worker_thread: None,
            },
            cancel,
            rx,
        })
    }

    pub(crate) fn request_cancel(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.snapshot.cancelling = true;
    }

    pub(crate) fn drain(&mut self) -> Vec<GpuBatchMsg> {
        let mut out = Vec::new();
        while let Ok(msg) = self.rx.try_recv() {
            match &msg {
                GpuBatchMsg::Started {
                    total_functions,
                    backend,
                    worker_thread,
                    ..
                } => {
                    self.snapshot.total_functions = *total_functions;
                    self.snapshot.backend = backend.clone();
                    self.snapshot.worker_thread = Some(*worker_thread);
                }
                GpuBatchMsg::FunctionDone {
                    completed,
                    total,
                    record,
                    ..
                } => {
                    self.snapshot.completed_functions = *completed;
                    self.snapshot.total_functions = *total;
                    self.snapshot.last_function_name = record.fn_name.clone();
                    self.snapshot.last_function_va = record.entry_va;
                }
                GpuBatchMsg::Finished { report, .. } => {
                    self.snapshot.completed_functions = report.functions_decompiled;
                    self.snapshot.total_functions = report.total_functions;
                }
                GpuBatchMsg::Error { .. } => {}
            }
            out.push(msg);
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn recv_blocking(&self) -> Result<GpuBatchMsg, RecvError> {
        self.rx.recv()
    }
}

fn run_gpu_batch_worker(
    job_id: u64,
    program_gen: u64,
    program: Arc<Program>,
    max_bytes: usize,
    max_functions: Option<usize>,
    cancel: Arc<AtomicBool>,
    tx: mpsc::Sender<GpuBatchMsg>,
) {
    let worker_thread = std::thread::current().id();
    let backend = ghidrust_decomp::probe_gpu_backend();
    let total_functions =
        ghidrust_decomp::discover_gpu_batch_targets(&program, max_functions).len();
    let _ = tx.send(GpuBatchMsg::Started {
        job_id,
        total_functions,
        backend: backend.clone(),
        worker_thread,
    });

    let backend_for_stream = backend.clone();
    let result = ghidrust_decomp::gpu_decompile_program_batch_streaming(
        &program,
        max_bytes,
        max_functions,
        Some(cancel.as_ref()),
        |completed, total, func| {
            let rec = DecompRecord::from_gpu_function(func, backend_for_stream.clone(), None);
            let _ = tx.send(GpuBatchMsg::FunctionDone {
                job_id,
                program_gen,
                completed,
                total,
                record: rec,
            });
        },
    );

    match result {
        Ok(report) => {
            let final_backend = ghidrust_decomp::GpuBackendInfo {
                mode: report.backend_mode,
                backend: report.backend.clone(),
                adapter: report.adapter.clone(),
                api: report.api.clone(),
                hardware_gpu: report.hardware_gpu,
                summary: if report.hardware_gpu {
                    format!("Detected device: {} ({})", report.adapter, report.api)
                } else {
                    "CPU fallback — no hardware GPU adapter detected; runs identical parallel batch pipeline on CPU".into()
                },
                fallback_reason: report.fallback_reason.clone(),
            };
            let final_records: Vec<DecompRecord> = report
                .functions
                .iter()
                .map(|f| DecompRecord::from_gpu_function(f, final_backend.clone(), None))
                .collect();
            let _ = tx.send(GpuBatchMsg::Finished {
                job_id,
                program_gen,
                report,
                records: final_records,
                worker_thread,
            });
        }
        Err(error) => {
            let _ = tx.send(GpuBatchMsg::Error {
                job_id,
                program_gen,
                error,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name)
    }

    #[test]
    fn analysis_worker_runs_off_ui_thread_streams_progress_and_caches() {
        let caller_tid = std::thread::current().id();
        let prog = Arc::new(load_path(fixture("analysis_lab.pe")).expect("load fixture"));
        let names = vec![
            "ASCII Strings".to_string(),
            "Unicode Strings".to_string(),
            "Function Start Search".to_string(),
            "Create Address Tables".to_string(),
        ];

        let job = AnalysisJobHandle::spawn(AnalysisJobSpec {
            job_id: 1,
            program: prog,
            names: names.clone(),
            use_gpu: false,
            mark_analyzed: true,
            focus_left_tab: None,
            gpu_batch_after: false,
            focus_va: None,
            decomp_engine: DecompEngine::Stage1,
            project_save: None,
        })
        .expect("spawn analysis worker");

        let mut started_stages = Vec::new();
        let mut finished_stages = Vec::new();
        let mut saw_finalizing = false;
        let finished;

        loop {
            let msg = job.recv_blocking().expect("worker msg");
            match msg {
                AnalysisMsg::StageStarted {
                    index,
                    analyzer_name,
                    worker_thread,
                    ..
                } => {
                    assert_ne!(worker_thread, caller_tid, "must run on worker thread");
                    started_stages.push((index, analyzer_name));
                }
                AnalysisMsg::StageFinished {
                    index,
                    analyzer_name,
                    worker_thread,
                    ..
                } => {
                    assert_ne!(worker_thread, caller_tid, "must run on worker thread");
                    finished_stages.push((index, analyzer_name));
                }
                AnalysisMsg::Finalizing { .. } => {
                    saw_finalizing = true;
                }
                AnalysisMsg::Finished {
                    program,
                    reverse_cache,
                    pane_cache,
                    decomp_record,
                    worker_thread,
                    ..
                } => {
                    assert_ne!(worker_thread, caller_tid, "must finish on worker thread");
                    finished = Some((program, reverse_cache, pane_cache, decomp_record));
                    break;
                }
                AnalysisMsg::Cancelled { .. } => panic!("unexpected cancel"),
                AnalysisMsg::Error { error, .. } => panic!("unexpected error: {error}"),
            }
        }

        assert_eq!(started_stages.len(), names.len());
        assert_eq!(finished_stages.len(), names.len());
        assert!(saw_finalizing);
        let (done_prog, rev_cache, pane_cache, decomp_rec) = finished.expect("finished payload");
        assert!(
            done_prog.analysis.functions.len() >= 2,
            "expected discovered functions on analysis_lab.pe"
        );
        assert_eq!(
            rev_cache.stats.function_count,
            done_prog.analysis.functions.len()
        );
        assert!(!pane_cache.entropy.is_empty());
        assert!(decomp_rec.is_some());
    }

    #[test]
    fn analysis_worker_honors_cooperative_cancellation() {
        let caller_tid = std::thread::current().id();
        let prog = Arc::new(load_path(fixture("analysis_lab.pe")).expect("load fixture"));
        let names: Vec<String> = ghidrust_core::analyzer_catalog()
            .into_iter()
            .filter(|a| a.default_enabled)
            .map(|a| a.name)
            .collect();
        assert!(names.len() >= 4);

        let mut job = AnalysisJobHandle::spawn(AnalysisJobSpec {
            job_id: 2,
            program: prog,
            names: names.clone(),
            use_gpu: false,
            mark_analyzed: true,
            focus_left_tab: None,
            gpu_batch_after: false,
            focus_va: None,
            decomp_engine: DecompEngine::Stage1,
            project_save: None,
        })
        .expect("spawn analysis worker");

        // Cancel immediately after receiving the first StageStarted event.
        let mut saw_cancelled = false;
        let mut completed_before_cancel = 0usize;
        loop {
            let msg = job.recv_blocking().expect("msg");
            match msg {
                AnalysisMsg::StageStarted { index, worker_thread, .. } => {
                    assert_ne!(worker_thread, caller_tid);
                    if index == 0 {
                        job.request_cancel();
                    }
                }
                AnalysisMsg::Cancelled {
                    completed_stages,
                    total_stages,
                    worker_thread,
                    ..
                } => {
                    assert_ne!(worker_thread, caller_tid);
                    assert_eq!(total_stages, names.len());
                    completed_before_cancel = completed_stages;
                    saw_cancelled = true;
                    break;
                }
                AnalysisMsg::Finished { .. } => {
                    // Only possible if all analyzers ran before cancel flag was read.
                    break;
                }
                AnalysisMsg::Error { error, .. } => panic!("unexpected error: {error}"),
                _ => {}
            }
        }
        assert!(
            saw_cancelled,
            "expected cooperative cancel before all {} analyzers finished",
            names.len()
        );
        assert!(completed_before_cancel < names.len());
    }

    #[test]
    fn loader_worker_loads_and_chains_open_and_analyze_off_thread() {
        let caller_tid = std::thread::current().id();
        let dir = std::env::temp_dir().join(format!(
            "ghidrust-gpui-jobs-chain-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut project = Project::create(&dir, "chain-test").expect("create project");
        let entry = project
            .import_file(fixture("analysis_lab.pe"))
            .expect("import fixture");

        let loader = LoadJobHandle::spawn(
            10,
            entry.display_name.clone(),
            LoadKind::ProjectFile {
                project,
                file_id: entry.id.clone(),
                post_action: PostLoadAction::AutoAnalyze,
            },
            DecompEngine::Stage1,
        )
        .expect("spawn loader");
        assert_eq!(loader.post_action, PostLoadAction::AutoAnalyze);

        let loaded = loader.recv_blocking().expect("load msg");
        let (prog, post_action, rev_cache, decomp_rec, load_tid) = match loaded {
            LoadMsg::Finished {
                program,
                post_action,
                reverse_cache,
                decomp_record,
                worker_thread,
                ..
            } => (
                program,
                post_action,
                reverse_cache,
                decomp_record,
                worker_thread,
            ),
            LoadMsg::Error { error, .. } => panic!("load error: {error}"),
            LoadMsg::Cancelled { .. } => panic!("unexpected cancel"),
        };

        assert_ne!(load_tid, caller_tid, "loader must run on worker thread");
        assert_eq!(post_action, PostLoadAction::AutoAnalyze);
        assert!(rev_cache.stats.section_count >= 1);
        assert!(
            decomp_rec.is_none(),
            "ProjectFile load must not silently run Stage-1 CPU decompilation"
        );

        // Chain into background Auto Analysis exactly as Shell::poll_load_job does.
        let defaults: Vec<String> = ghidrust_core::analyzer_catalog()
            .into_iter()
            .filter(|a| a.default_enabled)
            .map(|a| a.name)
            .collect();
        let analysis = AnalysisJobHandle::spawn(AnalysisJobSpec {
            job_id: 11,
            program: prog,
            names: defaults,
            use_gpu: false,
            mark_analyzed: true,
            focus_left_tab: None,
            gpu_batch_after: false,
            focus_va: None,
            decomp_engine: DecompEngine::Stage1,
            project_save: None,
        })
        .expect("spawn chained analysis");

        let done_prog;
        loop {
            match analysis.recv_blocking().expect("analysis msg") {
                AnalysisMsg::Finished {
                    program,
                    worker_thread,
                    ..
                } => {
                    assert_ne!(worker_thread, caller_tid);
                    done_prog = Some(program);
                    break;
                }
                AnalysisMsg::Error { error, .. } => panic!("chained analysis error: {error}"),
                AnalysisMsg::Cancelled { .. } => panic!("unexpected cancel"),
                _ => {}
            }
        }
        assert!(done_prog.unwrap().analysis.functions.len() >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decompile_worker_runs_off_thread_and_supersedes_stale_generations() {
        let caller_tid = std::thread::current().id();
        let mut prog = load_path(fixture("analysis_lab.pe")).expect("load");
        let _ = ghidrust_core::run_analyzers(&mut prog, &["Function Start Search"]).expect("fn");
        assert!(prog.analysis.functions.len() >= 2);
        let va1 = prog.analysis.functions[0].entry;
        let va2 = prog.analysis.functions[1].entry;
        let prog = Arc::new(prog);

        let prog_gen = 7u64;
        // Rapidly issue generation 1 (va1) followed immediately by generation 2 (va2).
        let job1 = DecompJobHandle::spawn(prog_gen, 1, Arc::clone(&prog), va1, DecompEngine::Stage1)
            .expect("spawn job1");
        let job2 = DecompJobHandle::spawn(prog_gen, 2, Arc::clone(&prog), va2, DecompEngine::Stage1)
            .expect("spawn job2");
        let latest_gen = 2u64;

        let mut active_decomp: Option<DecompRecord> = None;
        let mut cache = std::collections::HashMap::new();

        for job in [job1, job2] {
            match job.recv_blocking().expect("decomp msg") {
                DecompMsg::Done {
                    program_gen,
                    decomp_gen,
                    record,
                    worker_thread,
                    ..
                } => {
                    assert_ne!(worker_thread, caller_tid);
                    assert_eq!(program_gen, prog_gen);
                    if decomp_gen == latest_gen {
                        cache.insert(record.entry_va, record.clone());
                        active_decomp = Some(record);
                    }
                }
                DecompMsg::Error { error, .. } => panic!("decomp error: {error}"),
            }
        }

        let shown = active_decomp.expect("latest generation must be applied");
        assert_eq!(shown.entry_va, va2, "stale generation 1 must be discarded");
        assert!(cache.contains_key(&va2));
        assert!(!cache.contains_key(&va1));
    }

    #[test]
    fn search_worker_runs_off_thread() {
        let caller_tid = std::thread::current().id();
        let prog = Arc::new(load_path(fixture("tiny_x64.pe")).expect("load"));
        let job = SearchJobHandle::spawn(1, 1, prog, SearchJobKind::Strings).expect("spawn");
        let res = job.recv_blocking().expect("search result");
        assert_ne!(res.worker_thread, caller_tid);
        assert_eq!(res.tool, "strings");
        assert!(res.status.starts_with("Strings:"));
    }

    #[test]
    fn gpu_batch_worker_runs_off_thread_streams_functions_and_completes() {
        let caller_tid = std::thread::current().id();
        let mut prog = load_path(fixture("analysis_lab.pe")).expect("load fixture");
        let _ = ghidrust_core::run_analyzers(&mut prog, &["Function Start Search"]).expect("fn");
        let prog = Arc::new(prog);

        let job = GpuBatchJobHandle::spawn(42, 7, Arc::clone(&prog), 256 * 1024, None)
            .expect("spawn GPU batch worker");

        let mut saw_started = false;
        let mut streamed_records = Vec::new();
        let finished_payload;

        loop {
            match job.recv_blocking().expect("gpu batch msg") {
                GpuBatchMsg::Started {
                    job_id,
                    total_functions,
                    backend,
                    worker_thread,
                } => {
                    assert_eq!(job_id, 42);
                    assert_ne!(worker_thread, caller_tid, "must run off UI thread");
                    assert!(total_functions >= 2, "expected >=2 functions, got {total_functions}");
                    assert!(!backend.summary.is_empty());
                    saw_started = true;
                }
                GpuBatchMsg::FunctionDone {
                    program_gen,
                    completed,
                    total,
                    record,
                    ..
                } => {
                    assert_eq!(program_gen, 7);
                    assert!(completed >= 1 && completed <= total);
                    assert_eq!(record.engine, DecompEngine::Gpu);
                    assert!(!record.pseudo_c.trim().is_empty());
                    assert!(record.gpu_backend.is_some());
                    assert!(record.elapsed_ms.is_some());
                    assert!(record.ir_count.is_some());
                    assert!(record.badge_label().starts_with("Decompiled · GPU"));
                    streamed_records.push(record);
                }
                GpuBatchMsg::Finished {
                    job_id,
                    program_gen,
                    report,
                    records,
                    worker_thread,
                } => {
                    assert_eq!(job_id, 42);
                    assert_eq!(program_gen, 7);
                    assert_ne!(worker_thread, caller_tid);
                    finished_payload = Some((report, records));
                    break;
                }
                GpuBatchMsg::Error { error, .. } => panic!("unexpected GPU batch error: {error}"),
            }
        }

        assert!(saw_started);
        let (report, final_records) = finished_payload.expect("Finished payload");
        assert!(!report.cancelled);
        assert!(report.functions_decompiled >= 2);
        assert_eq!(streamed_records.len(), report.functions_decompiled);
        assert_eq!(final_records.len(), report.functions_decompiled);
    }

    #[test]
    fn gpu_batch_worker_supports_cooperative_cancel_and_progress_snapshot() {
        let mut prog = load_path(fixture("analysis_lab.pe")).expect("load fixture");
        let _ = ghidrust_core::run_analyzers(&mut prog, &["Function Start Search"]).expect("fn");
        let prog = Arc::new(prog);

        let mut job = GpuBatchJobHandle::spawn(43, 9, Arc::clone(&prog), 256 * 1024, None)
            .expect("spawn GPU batch worker");
        assert!(job.snapshot.progress_label().starts_with("GPU Batch · "));
        assert!((0.0..=1.0).contains(&job.snapshot.fraction()));

        // Request cancellation immediately and drain until completion without hanging.
        job.request_cancel();
        assert!(job.snapshot.cancelling);
        assert!(job
            .snapshot
            .progress_label()
            .starts_with("Cancelling GPU Batch · "));

        let mut saw_finished = false;
        let deadline = Instant::now() + std::time::Duration::from_secs(15);
        while Instant::now() < deadline {
            for msg in job.drain() {
                if let GpuBatchMsg::Finished { report, .. } = msg {
                    assert!(report.functions_decompiled <= report.total_functions);
                    saw_finished = true;
                }
            }
            if saw_finished {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(saw_finished, "cancelled GPU batch worker must terminate promptly");
    }

    #[test]
    fn loader_worker_project_file_preserves_post_load_actions_without_silent_decomp() {
        let dir = std::env::temp_dir().join(format!(
            "ghidrust-gpui-jobs-post-action-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut project = Project::create(&dir, "post-action-test").expect("create project");
        let entry = project
            .import_file(fixture("tiny_x64.pe"))
            .expect("import fixture");

        for (idx, expected) in [
            PostLoadAction::None,
            PostLoadAction::OpenAnalyzeDialog,
            PostLoadAction::GpuBatchDecompile,
        ]
        .into_iter()
        .enumerate()
        {
            let loader = LoadJobHandle::spawn(
                100 + idx as u64,
                entry.display_name.clone(),
                LoadKind::ProjectFile {
                    project: project.clone(),
                    file_id: entry.id.clone(),
                    post_action: expected,
                },
                DecompEngine::Stage1,
            )
            .expect("spawn loader");
            assert_eq!(loader.post_action, expected);

            match loader.recv_blocking().expect("load msg") {
                LoadMsg::Finished {
                    post_action,
                    run_decomp,
                    decomp_record,
                    program,
                    ..
                } => {
                    assert_eq!(post_action, expected);
                    assert!(!run_decomp, "ProjectFile load must keep run_decomp=false");
                    assert!(
                        decomp_record.is_none(),
                        "ProjectFile load must not silently decompile on open"
                    );
                    assert!(!program.name.is_empty());
                }
                LoadMsg::Error { error, .. } => panic!("unexpected load error: {error}"),
                LoadMsg::Cancelled { .. } => panic!("unexpected cancel"),
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/*
 * Copyright (c) 2026 Oleg Yukhnevich. Use of this source code is governed by the Apache 2.0 license.
 */

package dev.whyoleg.cryptography.tests

import dev.whyoleg.cryptography.*
import dev.whyoleg.cryptography.testhost.*
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import kotlin.time.Duration.Companion.minutes

// Storage layout:
// [run-id].json                       -> TestEnvironment
// [run-id]/[suite-id]/[test-id].json  -> TestExecutionReport
// [run-id]/[suite-id]/[test-id]/...   -> test nodes (see `TestStorage`)

// generates, validates and stores test data
internal fun runGenerationTest(
    provider: CryptographyProvider,
    // f.e. algorithm name
    suiteId: String,
    testId: String,
    store: Boolean,
    source: TestDataSource,
    block: suspend context(TestGenerationContext) () -> Unit,
): TestResult = runTest(timeout = 10.minutes) {
    val environment = TestEnvironment(provider)
    val runId = currentRunId(provider)
    val client = if (store) TestStorageClient.default() else TestStorageClient.noop()
    val root = TestStorage(client, emptyList())
    root.save(runId, environment, TestEnvironment.serializer())
    val storage = root.child(runId).child(suiteId)
    val report = TestReportBuilder()
    val context = TestGenerationContext(TestNode(storage.child(testId), testId, TestLimitationScope(environment), report))
    try {
        val _ = runNode(context.node) { context(context) { block() } }
    } finally {
        storage.save(testId, report.build(source), TestExecutionReport.serializer())
    }
    println(report.build(source).summary("$suiteId/$testId"))
    report.checkNotSkipped(testId, TestReportBuilder().mark())
    // tests which don't store data check API contracts, so they could have no nodes
    if (store) report.checkGenerated("$suiteId/$testId")
}

// validates all data stored by other runs (other providers, platforms, or previous runs of the same provider)
internal fun runRestorationTest(
    provider: CryptographyProvider,
    // f.e. algorithm name
    suiteId: String,
    block: suspend context(TestRestorationContext) () -> Unit,
): TestResult = runTest(
    // restores data of all environments (~25 on CI), so it takes much longer than generation, f.e. for ECDSA on simulators
    timeout = 30.minutes
) {
    val environment = TestEnvironment(provider)
    val runId = currentRunId(provider)
    val root = TestStorage(TestStorageClient.default(), emptyList())
    val report = TestReportBuilder()
    val restored = mutableListOf<String>()
    // to know which providers and platforms generated the data which failed to restore
    val failedRuns = mutableMapOf<String, TestEnvironment>()
    try {
        root.ids().filter { it != runId }.forEach { otherRunId ->
            val generatedBy = root.get(otherRunId, TestEnvironment.serializer())
            val storage = root.child(otherRunId).child(suiteId)
            storage.ids().forEach { testId ->
                val path = "$otherRunId/$testId"
                val source = storage.get(testId, TestExecutionReport.serializer()).source
                val scope = when (source) {
                    TestDataSource.Generated     -> TestLimitationScope(environment, generatedBy)
                    TestDataSource.Specification -> TestLimitationScope(environment)
                }
                val mark = report.mark()
                val failures = report.failures.size
                val context = TestRestorationContext(TestNode(storage.child(testId), path, scope, report))
                try {
                    val _ = runNode(context.node) { context(context) { block() } }
                } catch (cause: CancellationException) {
                    throw cause
                } catch (cause: Throwable) {
                    report.failures += cause
                }
                if (report.failures.size > failures) failedRuns[otherRunId] = generatedBy
                report.checkNotSkipped(path, mark)
                restored += path
            }
        }
    } finally {
        // the report is stored per run, to not mix it with generated ones
        root.child(runId).child("$suiteId.restore").save("report", report.build(), TestExecutionReport.serializer())
    }
    println(report.build().summary("$suiteId/restore (${restored.size} test(s))"))
    if (report.failures.isNotEmpty()) throw AssertionError(
        buildString {
            appendLine("[$suiteId/restore] ${report.failures.size} node(s) failed to restore:")
            report.failures.take(MAX_REPORTED_FAILURES).forEach { appendLine("  - ${it.message}") }
            if (report.failures.size > MAX_REPORTED_FAILURES) appendLine("  - ... and ${report.failures.size - MAX_REPORTED_FAILURES} more")
            appendLine("Data was generated in:")
            failedRuns.forEach { (runId, generatedBy) -> appendLine("  - $runId: $generatedBy") }
        },
        report.failures.first(),
    )
}

private const val MAX_REPORTED_FAILURES = 50

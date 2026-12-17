package app.template.patches.example

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.InstructionLocation.MatchAfterImmediately
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.methodCall
import app.morphe.patcher.newInstance
import app.morphe.patcher.opcode
import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.string
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction

private val COMPATIBILITY_ONEPLUS_IR = Compatibility(
    name = "OnePlus IR Remote",
    packageName = "com.oplus.consumerIRApp",
    apkFileType = ApkFileType.APK,
    appIconColor = 0xFF0055,
    targets = listOf(
        AppTarget(version = null, isExperimental = true),
        AppTarget(version = "17.0.35")
    )
)

@Suppress("unused")
val enableNonColorOSPatch = bytecodePatch(
    name = "Enable non-ColorOS ROM support",
    description = "Allows OnePlus IR Remote to run on non-ColorOS/OxygenOS devices."
) {
    compatibleWith(COMPATIBILITY_ONEPLUS_IR)

    execute {
        // 1. تجاوز فحص إصدار واجهة ColorOS (COUIVersionUtil)
        val versionClassFingerprint = Fingerprint(
            returnType = "I",
            parameters = emptyList(),
            filters = listOf(
                string("getOSVersionCode failed. error = ")
            )
        )
        versionClassFingerprint.matchOrNull()?.let { versionMatch ->
            versionMatch.classDef.methods.firstOrNull {
                it.returnType == "Z" && it.parameters.isEmpty()
            }?.addInstructions(
                0,
                """
                    const/4 v0, 0x1
                    return v0
                """
            )

            versionMatch.method.addInstructions(
                0,
                """
                    const/16 v0, 0x24
                    return v0
                """
            )
        }

        // 2. إصلاح مورد androidx.startup المفقود في AppInitializer
        val appInitializerFingerprint = Fingerprint(
            definingClass = "Landroidx/startup/AppInitializer;",
            name = "discoverAndInitialize",
            parameters = listOf("Landroid/os/Bundle;"),
            filters = listOf(
                methodCall(definingClass = "Landroid/content/Context;", name = "getString"),
                opcode(Opcode.MOVE_RESULT_OBJECT, MatchAfterImmediately())
            )
        )
        appInitializerFingerprint.matchOrNull()?.let { match ->
            val moveResultMatch = match.instructionMatches[1]
            val reg = moveResultMatch.getInstruction<OneRegisterInstruction>().registerA
            match.method.replaceInstruction(
                moveResultMatch.index,
                """const-string v$reg, "androidx.startup""""
            )
        }

        // 3. تجاوز فحص النافذة المرنة (FlexibleWindowManager)
        val flexibleWindowFingerprint = Fingerprint(
            filters = listOf(
                methodCall(
                    definingClass = "Lcom/oplus/flexiblewindow/FlexibleWindowManager;",
                    name = "getFlexibleWindowState"
                ),
                opcode(Opcode.MOVE_RESULT, MatchAfterImmediately())
            )
        )
        flexibleWindowFingerprint.matchAllOrNull()?.forEach { match ->
            val callIndex = match.instructionMatches[0].index
            val moveMatch = match.instructionMatches[1]
            val reg = moveMatch.getInstruction<OneRegisterInstruction>().registerA
            match.method.replaceInstruction(callIndex, "nop")
            match.method.replaceInstruction(moveMatch.index, "const/4 v$reg, 0x0")
        }

        // 4. تجاوز معدل التحديث الديناميكي (DynamicFrameRateManager)
        val dynamicFrameRateFingerprint = Fingerprint(
            filters = listOf(
                methodCall(definingClass = "Lcom/oplus/dynamicframerate/DynamicFrameRateManager;")
            )
        )
        dynamicFrameRateFingerprint.matchAllOrNull()?.forEach { match ->
            val callIndex = match.instructionMatches[0].index
            val instructions = match.method.implementation!!.instructions.toList()
            val nextInsn = instructions.getOrNull(callIndex + 1)
            match.method.replaceInstruction(callIndex, "nop")
            if (nextInsn is OneRegisterInstruction && nextInsn.opcode.name.startsWith("MOVE_RESULT")) {
                match.method.replaceInstruction(callIndex + 1, "const/4 v${nextInsn.registerA}, 0x0")
            }
        }

        // 5. تعطيل إضاءة أزرار أوبو (OplusView)
        val oplusViewFingerprint = Fingerprint(
            returnType = "V",
            filters = listOf(
                newInstance("Lcom/oplus/view/OplusView;")
            )
        )
        oplusViewFingerprint.matchAllOrNull()?.forEach { match ->
            match.method.addInstructions(0, "return-void")
        }

        // 6. تجاوز فحص ميزات نظام أوبو (OplusFeatureConfigManager)
        val featureConfigFingerprint = Fingerprint(
            filters = listOf(
                methodCall(definingClass = "Lcom/oplus/content/OplusFeatureConfigManager;")
            )
        )
        featureConfigFingerprint.matchAllOrNull()?.forEach { match ->
            val callIndex = match.instructionMatches[0].index
            val instructions = match.method.implementation!!.instructions.toList()
            val nextInsn = instructions.getOrNull(callIndex + 1)
            match.method.replaceInstruction(callIndex, "nop")
            if (nextInsn is OneRegisterInstruction && nextInsn.opcode.name.startsWith("MOVE_RESULT")) {
                val opcodeName = nextInsn.opcode.name
                val replacement = if (opcodeName == "MOVE_RESULT_OBJECT") {
                    "const/4 v${nextInsn.registerA}, 0x0"
                } else {
                    "const/4 v${nextInsn.registerA}, 0x1"
                }
                match.method.replaceInstruction(callIndex + 1, replacement)
            }
        }
    }
}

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
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter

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
            returnType = "I",
            filters = listOf(
                methodCall(
                    definingClass = "Lcom/oplus/flexiblewindow/FlexibleWindowManager;",
                    name = "getFlexibleWindowState"
                )
            )
        )
        flexibleWindowFingerprint.matchAllOrNull()?.forEach { match ->
            match.method.addInstructions(
                0,
                """
                    const/4 v0, 0x0
                    return v0
                """
            )
        }

        // 4. تعطيل إضاءة أزرار أوبو (OplusView)
        val oplusViewFingerprint = Fingerprint(
            returnType = "V",
            filters = listOf(
                newInstance("Lcom/oplus/view/OplusView;")
            )
        )
        oplusViewFingerprint.matchAllOrNull()?.forEach { match ->
            match.method.addInstructions(0, "return-void")
        }

        // 5. إنشاء فئة وهمية لـ OplusFeatureConfigManager (نظيفة 100% بدون VerifyError)
        val featureConfigStub = ImmutableClassDef(
            "Lcom/oplus/content/OplusFeatureConfigManager;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(
                ImmutableMethod(
                    "Lcom/oplus/content/OplusFeatureConfigManager;",
                    "<init>",
                    emptyList(),
                    "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value,
                    null,
                    null,
                    MutableMethodImplementation(1).apply {
                        addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                    }
                ),
                ImmutableMethod(
                    "Lcom/oplus/content/OplusFeatureConfigManager;",
                    "getInstance",
                    emptyList(),
                    "Lcom/oplus/content/OplusFeatureConfigManager;",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                    null,
                    null,
                    MutableMethodImplementation(1).apply {
                        addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
                        addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
                    }
                ),
                ImmutableMethod(
                    "Lcom/oplus/content/OplusFeatureConfigManager;",
                    "hasFeature",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Z",
                    AccessFlags.PUBLIC.value,
                    null,
                    null,
                    MutableMethodImplementation(2).apply {
                        addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
                        addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                    }
                )
            )
        )
        mutableClassDefBy(featureConfigStub)

        // 6. إنشاء فئة وهمية لـ DynamicFrameRateManager (نظيفة 100% بدون VerifyError)
        val dynamicFrameRateStub = ImmutableClassDef(
            "Lcom/oplus/dynamicframerate/DynamicFrameRateManager;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(
                ImmutableMethod(
                    "Lcom/oplus/dynamicframerate/DynamicFrameRateManager;",
                    "getDynamicFrameRateType",
                    emptyList(),
                    "I",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                    null,
                    null,
                    MutableMethodImplementation(1).apply {
                        addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
                        addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                    }
                ),
                ImmutableMethod(
                    "Lcom/oplus/dynamicframerate/DynamicFrameRateManager;",
                    "setFrameRate",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/Object;", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("Landroid/os/Bundle;", null, null)
                    ),
                    "Z",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                    null,
                    null,
                    MutableMethodImplementation(4).apply {
                        addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
                        addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                    }
                ),
                ImmutableMethod(
                    "Lcom/oplus/dynamicframerate/DynamicFrameRateManager;",
                    "setFrameRate",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/Object;", null, null),
                        ImmutableMethodParameter("I", null, null)
                    ),
                    "Z",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                    null,
                    null,
                    MutableMethodImplementation(2).apply {
                        addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
                        addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                    }
                )
            )
        )
        mutableClassDefBy(dynamicFrameRateStub)
    }
}

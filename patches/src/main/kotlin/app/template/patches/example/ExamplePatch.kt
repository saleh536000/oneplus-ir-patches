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
    description = "Allows OnePlus IR Remote to run on non-ColorOS/OxygenOS devices with full cloud database access."
) {
    compatibleWith(COMPATIBILITY_ONEPLUS_IR)
    extendWith("extensions/extension.mpe")

    execute {
        // 0. تفعيل انتحال التوقيع الأصلي في بداية onCreate قبل تهيئة خوادم Kookong
        val appOnCreateFingerprint = Fingerprint(
            definingClass = "Lcom/oplus/consumerIRApp/navigation/IrApplication;",
            name = "onCreate",
            parameters = emptyList()
        )
        appOnCreateFingerprint.matchOrNull()?.let { match ->
            match.method.addInstructions(
                0,
                "invoke-static {p0}, Lapp/template/extension/SignatureSpoof;->hook(Landroid/content/Context;)V"
            )
        }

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

        // 5. إجبار COUIRecyclerView على استخدام تمرير اللمس القياسي لـ RecyclerView
        val interceptTouchFingerprint = Fingerprint(
            definingClass = "Landroidx/recyclerview/widget/COUIRecyclerView;",
            name = "onInterceptTouchEvent",
            parameters = listOf("Landroid/view/MotionEvent;")
        )
        interceptTouchFingerprint.matchOrNull()?.let { match ->
            match.method.addInstructions(
                0,
                """
                    invoke-super {p0, p1}, Landroidx/recyclerview/widget/RecyclerView;->onInterceptTouchEvent(Landroid/view/MotionEvent;)Z
                    move-result v0
                    return v0
                """
            )
        }

        val onTouchFingerprint = Fingerprint(
            definingClass = "Landroidx/recyclerview/widget/COUIRecyclerView;",
            name = "onTouchEvent",
            parameters = listOf("Landroid/view/MotionEvent;")
        )
        onTouchFingerprint.matchOrNull()?.let { match ->
            match.method.addInstructions(
                0,
                """
                    invoke-super {p0, p1}, Landroidx/recyclerview/widget/RecyclerView;->onTouchEvent(Landroid/view/MotionEvent;)Z
                    move-result v0
                    return v0
                """
            )
        }

        // 6. إجبار COUIScrollView على استخدام التمرير القياسي لـ NestedScrollView
        val couiScrollInterceptFingerprint = Fingerprint(
            definingClass = "Lcom/coui/appcompat/scrollview/COUIScrollView;",
            name = "onInterceptTouchEvent",
            parameters = listOf("Landroid/view/MotionEvent;")
        )
        couiScrollInterceptFingerprint.matchOrNull()?.let { match ->
            match.method.addInstructions(
                0,
                """
                    invoke-super {p0, p1}, Landroidx/core/widget/NestedScrollView;->onInterceptTouchEvent(Landroid/view/MotionEvent;)Z
                    move-result v0
                    return v0
                """
            )
        }

        val couiScrollTouchFingerprint = Fingerprint(
            definingClass = "Lcom/coui/appcompat/scrollview/COUIScrollView;",
            name = "onTouchEvent",
            parameters = listOf("Landroid/view/MotionEvent;")
        )
        couiScrollTouchFingerprint.matchOrNull()?.let { match ->
            match.method.addInstructions(
                0,
                """
                    invoke-super {p0, p1}, Landroidx/core/widget/NestedScrollView;->onTouchEvent(Landroid/view/MotionEvent;)Z
                    move-result v0
                    return v0
                """
            )
        }
    }
}

package com.lansync.app;

import com.lansync.ui.MainFrame;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.GraphicsEnvironment;

/**
 * Application entry point for LAN Sync &amp; Monitor (LANP v1).
 * Launches the Swing GUI by default, or interactive CLI when passed --cli [NodeName].
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && ("--cli".equals(args[0]) || "--discovery-cli".equals(args[0]))) {
            String nodeName = args.length > 1 ? args[1] : null;
            NetworkCliRunner.run(nodeName);
            return;
        }

        if (GraphicsEnvironment.isHeadless()) {
            System.out.println("Headless environment detected. Launching CLI mode...");
            String nodeName = args.length > 0 ? args[0] : null;
            NetworkCliRunner.run(nodeName);
            return;
        }

        String customNodeName = args.length > 0 ? args[0] : null;
        SwingUtilities.invokeLater(() -> {
            installBestSwingLookAndFeel();
            try {
                MainFrame frame = new MainFrame(customNodeName);
                frame.setVisible(true);
            } catch (Exception e) {
                JOptionPane.showMessageDialog(null,
                        "Failed to start LAN Sync & Monitor: " + e.getMessage(),
                        "Startup Error", JOptionPane.ERROR_MESSAGE);
            }
        });
    }

    private static void installBestSwingLookAndFeel() {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            for (UIManager.LookAndFeelInfo info : UIManager.getInstalledLookAndFeels()) {
                if ("Nimbus".equals(info.getName())) {
                    try {
                        UIManager.setLookAndFeel(info.getClassName());
                    } catch (Exception ignoredNimbus) {
                    }
                    break;
                }
            }
        }
    }
}

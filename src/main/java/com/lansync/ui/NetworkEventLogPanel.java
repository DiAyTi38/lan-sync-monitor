package com.lansync.ui;

import com.lansync.protocol.NetworkEvent;
import com.lansync.protocol.NetworkEventListener;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Real-time bounded Network Event Log panel listening to events from all modules on EDT.
 */
public final class NetworkEventLogPanel extends JPanel implements NetworkEventListener {

    private static final int MAX_LOG_LINES = 500;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private final JTextArea logArea = new JTextArea(8, 80);
    private final Deque<String> lines = new ArrayDeque<>(MAX_LOG_LINES);

    public NetworkEventLogPanel() {
        setLayout(new BorderLayout(4, 4));
        setBorder(BorderFactory.createTitledBorder("Network Event Log"));

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        add(new JScrollPane(logArea), BorderLayout.CENTER);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        JButton clearBtn = new JButton("Clear Log");
        clearBtn.addActionListener(e -> {
            lines.clear();
            logArea.setText("");
        });
        footer.add(clearBtn);
        add(footer, BorderLayout.SOUTH);
    }

    @Override
    public void onNetworkEvent(NetworkEvent event) {
        if (event == null) {
            return;
        }
        String line = String.format("[%s] %-16s | %-15s | %s",
                TIME_FMT.format(event.timestamp()),
                event.type(),
                event.sourceModule(),
                event.message());

        SwingUtilities.invokeLater(() -> {
            if (lines.size() >= MAX_LOG_LINES) {
                lines.removeFirst();
            }
            lines.addLast(line);
            logArea.setText(String.join("\n", lines));
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }
}

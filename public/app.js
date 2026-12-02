let selected;
function render() {
  const alerts = rows('alerts');
  const baselines = rows('baselines');
  const files = [...new Set([...alerts,...baselines].map(row => row.data.File))];
  if (!files.includes(selected)) selected = files[0];
  $('#integrity-controls').innerHTML = actionButton('baseline','Capture initial baselines')+actionButton('scan','Scan configured files');
  $('#events').innerHTML = '<h2>Detection timeline</h2><div class="timeline">'+alerts.map(row =>
    '<article class="panel"><small>'+escape(displayTime(row.data.Time))+'</small><h3>'+escape(row.data.Status)+
    '</h3><p>'+escape(row.data.File)+'</p><button data-event="'+row.id+'">Inspect file</button></article>').join('')+
    (alerts.length?'':'<p>No detections in this data source.</p>')+'</div><h2>Audit events</h2><ol>'+rows('audit').map(({data}) =>
      '<li>'+escape(displayTime(data.Time)+' · '+data.Event+' · '+data.Detail)+'</li>').join('')+'</ol>';
  $('#fingerprints').innerHTML = '<h2 tabindex="-1">File evidence</h2><label>File <select id="file-filter">'+files.map((file,i) =>
    '<option value="'+i+'"'+(file===selected?' selected':'')+'>'+escape(file)+'</option>').join('')+'</select></label>'+
    fileEvidence(baselines,alerts);
  $('#file-filter').onchange = event => { selected = files[Number(event.target.value)]; render(); $('#file-filter').focus(); };
  document.querySelectorAll('[data-event]').forEach(button => button.onclick = () => {
    selected = alerts.find(row => row.id === Number(button.dataset.event)).data.File; render(); $('#fingerprints h2').focus();
  });
}
function fileEvidence(baselines,alerts) {
  const baseline = baselines.find(row => row.data.File === selected);
  const related = alerts.filter(row => row.data.File === selected);
  return '<h3>Saved SHA-256</h3>' + (baseline ? '<code>'+escape(baseline.data['SHA-256'])+'</code>' : '<p>No baseline stored.</p>') +
    '<h3>Recorded changes</h3>' + related.map(({data}) => '<p>'+escape(data.Status+' · '+displayTime(data.Time))+'</p>' + (data['Observed SHA-256'] ? '<code>'+escape(data['Observed SHA-256'])+'</code>' : '')).join('');
}

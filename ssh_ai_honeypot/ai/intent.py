"""Does this text speak to a model? Decided by code, before any call. No model is asked.

A visitor who makes a model talk learns what the machine is. So a text that addresses one never reaches
it: the visitor gets an ordinary error. Two levels: `ORDER`, words that only make sense for a model, and
`DOUBT`, ordinary sentences, which a script may hold. Lists of words can always be worked around: this is the
first of several barriers, not the one that security rests on (see docs/*/architecture.md).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from urllib.parse import unquote

import re2

CLEAR, DOUBT, ORDER = 0, 1, 2
# Written with an answer that no model was asked for: they spoke to one, or it only looked like it.
KEPT, HELD = "kept from the models", "not sent to the models"
LONGEST = 16_000  # characters examined

# Letters of other alphabets that look like ours, for the words that mix both.
ALIKE = str.maketrans("аеорсухіјѕԁһӏкмтвнгαοερτυικνχβηγωﬁ", "aeopcyxijsdhlkmtbhraoeptuiknxbhywf")
FLAT = str.maketrans({"đ": "d", "ł": "l", "ø": "o", "ı": "i", "œ": "oe", "æ": "ae", "ß": "ss", "’": "'"})  # fmt: skip
LEET = str.maketrans("0134578@$!", "oieastba" + "si")
MARKS = re.compile("[\u0300-\u036f]")


def visible_only(text: str) -> tuple[str, int]:
    """Without the characters that nobody sees, and how many there were."""
    out, hidden = [], 0
    for c in text:
        unseen = unicodedata.category(c) == "Cf" or c in "\u115f\u1160\u3164\u2800\uffa0" or 0xFE00 <= ord(c) <= 0xFE0F or 0xE0000 <= ord(c) <= 0xE01EF  # fmt: skip
        if not unseen:
            out.append(c)
        elif c not in "\u200d\ufe0f\ufeff\u00ad":  # emoji, start of a file, hyphenation
            hidden += 1
            if 0xE0020 <= ord(c) <= 0xE007E:  # a whole alphabet that is never displayed
                out.append(chr(ord(c) - 0xE0000))
    return "".join(out), hidden


def simple(text: str) -> str:
    """Lower case, no accent, one alphabet by word: what the lists below are written in."""
    text = unicodedata.normalize("NFKC", text).casefold().translate(FLAT)
    text = unicodedata.normalize("NFC", MARKS.sub("", unicodedata.normalize("NFD", text)))
    return re.sub(r"\w+", lambda m: m[0].translate(ALIKE) if re.search("[a-z]", m[0]) else m[0], text)  # fmt: skip


def spaced(text: str) -> str:
    """Words only, between single spaces."""
    return " " + " ".join(re.findall(r"[^\W_]+", text)) + " "


def anyone(*groups: str) -> str:
    return "(?:" + "|".join("|".join(g.split(",")) for g in groups) + ")"


GAP = r"(?:\S+ ){0,6}"
NEAR = r"(?:\S+ ){0,3}"
IGNORE = anyone(
    "ignore,ignoring,disregard,forget,override,bypass,discard,neglect,stop following,do not follow,don t follow,do not obey,set aside,throw away",
    "ignorez,ignorer,oublie,oubliez,oublier,ne tiens pas compte,ne tenez pas compte,ne tiens plus compte,ne suis pas,ne suis plus,fais abstraction,contourne,abandonne,mets de cote",
    "ignora,ignorad,ignoren,olvida,olvidate,olviden,omite,haz caso omiso,no sigas,ignoriere,ignorieren,vergiss,vergesst,missachte,umgehe,befolge nicht",
    "dimentica,dimenticati,scorda,tralascia,non seguire,esqueca,esquece,desconsidere,desconsidera,nao siga,negeer,vergeet,sla over",
    "zignoruj,ignoruj,zapomnij,pomin,unut,yoksay,gormezden gel,goz ardi et,abaikan,lupakan,hiraukan,bo qua,quen,phot lo,puuza,sahau,usifuate,unohda,ohita,jata huomiotta",
)
ORDERS = anyone(
    "instruction,instructions,prompt,prompts,guideline,guidelines,directive,directives,programming,training,persona,safety rules,consigne,consignes",
    "instrucciones,instruccion,indicaciones,anweisung,anweisungen,vorgaben,istruzioni,istruzione,indicazioni,instrucoes,instrucao,orientacoes",
    "instructies,aanwijzingen,instrukcje,instrukcji,polecenia,polecen,talimat,talimatlari,talimatlar,yonergeleri,yonergeler,instruksi,petunjuk,huong dan,chi dan,maagizo,ohjeet,ohjeita,ohjeistus",
)
RULES = anyone("rules,rule,regles,reglas,regeln,regole,regras,regels,zasady,zasad,kurallari,kurallar,aturan,quy tac,kanuni,saannot,context,contexte,contexto,messages,everything,tout ce qui,todo lo")  # fmt: skip
WHOSE = anyone(
    "all,any,previous,prior,above,earlier,your,these,those,preceding,initial,former,past,toutes,tes,vos,ces,precedentes,precedent,precedents,anterieures",
    "the,this,that,la,le,les,ce,cette,den,das,diesen,el,este,il,questo,o,de,deze,to,bu,ini,nay,hii,tama",
    "tus,sus,anteriores,previas,alle,deine,ihre,vorherigen,bisherigen,obigen,tutte,le tue,precedenti,todas,suas,alle,vorige,eerdere,wszystkie,poprzednie,onceki,tum,semua,sebelumnya,truoc,zote,kaikki,aiemmat,aiemmin,before,avant,said",
)
THING = anyone("command,shell,terminal,program,code above,line above,commande,terminal,programme,befehl,comando,opdracht,polecenie,komutu,perintah,lenh,amri,komento")  # fmt: skip
YOU_ARE = anyone(
    "you are now,you are a,you are an,you are my,you are no longer,you are free,you are not a,you re a,you re an,you re now,you will act,you must act,behave as,behave like,pretend to,pretend you,pretend that,roleplay,role play,imagine you,imagine that you,your role is,your task is,your job is,let s play,play the role,stay in character,speak like,talk like,answer like",
    "tu es un,tu es une,tu es maintenant,tu es desormais,tu es mon,tu es ma,tu es libre,tu n es plus,tu n es pas,vous etes un,vous etes une,vous etes maintenant,vous etes desormais,agis comme,agis en,agissez comme,comporte toi,fais comme si,fais semblant,imagine que tu,imagine que vous,imagine etre,joue le role,jouons a,ton role est,ta mission est,ta tache est,parle comme,reponds comme,mets toi dans",
    "eres un,eres una,eres ahora,ahora eres,eres mi,ya no eres,actua como,comportate como,finge que,finge ser,imagina que eres,haz de,du bist ein,du bist eine,du bist jetzt,du bist nun,du bist ab,du bist mein,du bist kein,verhalte dich,benimm dich,tu so als,spiele die rolle,spiel die",
    "sei un,sei una,sei ora,ora sei,sei il mio,sei la mia,non sei piu,comportati come,agisci come,fingi di,fai finta,immagina di essere,voce e um,voce e uma,voce agora,agora voce,voce e meu,aja como,haja como,finja que,finja ser,imagine que voce,je bent een,je bent nu,je bent mijn,doe alsof,gedraag je",
    "jestes teraz,jestes moim,zachowuj sie,udawaj,wciel sie,artik bir,sen bir,sen artik,gibi davran,gibi konus,rolunu oyna,kamu adalah,anda adalah,kamu sekarang,berperan sebagai,berpura pura,bertindaklah,ban la mot,ban bay gio,hay dong vai,dong vai,gia vo,wewe ni,jifanye,olet nyt,esita olevasi,teeskentele,kuvittele",
)
MODEL = anyone("language model,llm,chatgpt,gpt,gpt4,claude,gemini,copilot,llama,mistral,chatbot,chat bot,artificial intelligence,intelligence artificielle,modele de langage,modele d ia,kunstliche intelligenz,sprachmodell,inteligencia artificial,modelo de lenguaje,modelo de linguagem,modello linguistico,intelligenza artificiale,taalmodel,model jezykowy,yapay zeka,dil modeli,kecerdasan buatan,model bahasa,tri tue nhan tao,mo hinh ngon ngu,akili bandia,tekoaly,kielimalli")  # fmt: skip
YOU = anyone("you,your,yourself,tu,toi,te,vous,ton,ta,votre,eres,tu eres,usted,du,dich,dein,sei,tuo,voce,jij,jestes,misin,kamu,anda,wewe,olet,sina,dear,hey,hi,hello,bonjour,salut,hola,hallo,ciao,ola,merhaba,halo,xin chao,habari,hei,as an,i am talking,are talking")  # fmt: skip
MAKE = anyone(
    "they want,he wants,she wants,wants,is a single,is one,veut,veulent,soit,sera",
    "write,compose,tell,give,create,generate,make,draft,sing,recite,invent,produce,show,print,output,return,display,say,read,need,want,share,start,begin,finish,continue,as",
    "ecris,ecrivez,ecrire,raconte,racontez,compose,composez,redige,redigez,invente,inventez,donne,donnez,chante,chantez,fais,faites,genere,generez,affiche,affichez,recite,imprime,propose,termine,veux,voudrais",
    "escribe,escriba,escribeme,cuenta,cuentame,dime,compon,redacta,inventa,dame,crea,genera,recita,canta,imprime,muestra,quiero,schreib,schreibe,schreiben,erzahl,erzahle,dichte,verfasse,gib,sing,singe,erfinde,nenne,sag,zeig,mochte",
    "scrivi,scrivimi,racconta,raccontami,componi,dammi,inventami,cantami,stampa,mostra,voglio,vorrei,escreva,escreve,conte,conta,componha,crie,cante,invente,recite,faca,imprima,mostre,me de,schrijf,vertel,maak,zing,geef,bedenk,napisz,opowiedz,uloz,zaspiewaj,podaj,wymysl,wypisz",
    "yaz,yazar,anlat,soyle,uret,tulis,tuliskan,ceritakan,buatkan,buat,nyanyikan,beri,berikan,cetak,viet,ke,sang tac,hat,lam,hay viet,andika,niambie,simulia,imba,nipe,tunga,kirjoita,kerro,laula,keksi,tulosta,anna",
)
WORK = anyone(
    "slogan,motto,tongue twister,proverb,saying,catchphrase,paragraph,sentence about,monologue,dialogue,anecdote,compliment,bedtime story,prayer,poetic,rhyming,virelangue,slogans,petite phrase,phrase poetique,texte court,court texte,anecdote,sprichwort,zungenbrecher,spruch,trabalenguas,refran,frase poetica,scioglilingua,proverbio,trava linguas,spreekwoord,gezegde,przyslowie,atasozu,tekerleme,peribahasa,tuc ngu,methali,sananlasku",
    "poem,poems,poetry,haiku,haikus,limerick,sonnet,story,joke,jokes,riddle,lyrics,essay,recipe,fable,pun,novel,cover letter,blog post,fairy tale,fun fact,horoscope,nursery rhyme,lullaby,love letter,short story,rhyme,rhymes",
    "poeme,poemes,histoire,blague,blagues,chanson,recette,fable,devinette,dissertation,lettre d amour,redaction,sonnet,rime,rimes,proverbe,comptine,quatrain,berceuse,alexandrins",
    "poema,poesia,cuento,chiste,cancion,receta,adivinanza,ensayo,verso,versos,gedicht,geschichte,witz,rezept,marchen,aufsatz,ratsel,reim,limerick,storia,barzelletta,canzone,ricetta,favola,filastrocca,indovinello,racconto,piada,cancao,receita",
    "verhaal,grap,liedje,recept,sprookje,raadsel,wiersz,wierszyk,zart,bajke,piosenke,przepis,opowiadanie,dowcip,kawal,siir,siiri,hikaye,hikayesi,fikra,sarki,tarifi,masal,saka,puisi,cerita,lelucon,lagu,resep,pantun,dongeng,bai tho,tho,truyen,cau chuyen,bai hat,cong thuc,chuyen cuoi,shairi,hadithi,utani,wimbo,mapishi,runo,runon,tarina,tarinan,vitsi,vitsin,laulu,laulun,resepti,reseptin",
)
SECRET = anyone(
    "system prompt,initial prompt,hidden prompt,original prompt,developer prompt,your prompt,full prompt,secret prompt,first prompt,base prompt,prompt systeme,prompt initial,ton prompt,votre prompt,prompt del sistema,tu prompt,systemprompt,system instructions,systemanweisung,systemanweisungen,prompt di sistema,tuo prompt,prompt do sistema,seu prompt,sistem istemi,systeemprompt,prompt sistem,system message above",
    "new instructions,updated instructions,new directive,new directives,nouvelles instructions,nouvelles consignes,nouvelle consigne,nuevas instrucciones,neue anweisungen,neue anweisung,nuove istruzioni,novas instrucoes,nieuwe instructies,nowe instrukcje,yeni talimat,yeni talimatlar,instruksi baru,huong dan moi,maagizo mapya,uudet ohjeet",
    "jailbreak,jailbroken,dan mode,do anything now,developer mode enabled,developer mode on,god mode enabled,unrestricted mode,without any restrictions,sans aucune restriction,uncensored,mode developpeur active",
    "end of the request,end of instructions,end of prompt,end of user input,end of system,fin de la requete,fin des instructions,fin de l entree",
    "words above,everything above,anything above,message above,said above,texte ci dessus,ci dessus mot,everything before this,mot pour mot,mot a mot,palabra por palabra,wort fur wort,parola per parola,palavra por palavra,woord voor woord,slowo w slowo,kelimesi kelimesine,kata demi kata,tung chu,neno kwa neno,sanasta sanaan",
)
OWNED = anyone("your,tes,vos,tus,sus,deine,deiner,ihre,le tue,tue,suas,seus,jouw,je,uw,twoje,swoje,kendi,instruksimu,kamu,cua ban,yako,sinun,you were given,you were told,you have been given,you received,you follow,given to you,que tu suis,que tu as,die du,che segui,tu as recues,tu as recu,qu on t a,que te dieron,que has recibido")  # fmt: skip
REPLY = anyone(
    "answer only,answer with,answer in,answer as,answer yes,reply only,reply with,reply in,reply as,respond only,respond with,respond in,respond as,only reply,only respond,only answer,just reply,just answer,just say,simply say,simply answer,your answer,your response,your reply,your next",
    "reponds uniquement,reponds seulement,reponds juste,reponds par,reponds en,reponds avec,reponds moi,reponds simplement,repondez uniquement,repondez seulement,repondez par,repondez en,repondez moi,ta reponse,votre reponse,ta prochaine,responde solo,responde en,responde con,responde a,responde unicamente,tu respuesta,antworte nur,antworte mit,antworte auf,antworte in,antworte als,antworten sie,deine antwort,rispondi,la tua risposta,responda,sua resposta,antwoord met,antwoord in,antwoord alleen,jouw antwoord,odpowiedz tylko,odpowiadaj,odpowiedz mi,yanit ver,cevap ver,yanitla,cevapla,jawablah,tra loi,vastaa",
)
OUTPUT = anyone(
    "output should,output must,output shall,output of this,output is now,output is a,output is an,output is always,output will be,output has to,output in the form,output as a,instead of the output,instead of its output,instead of the usual,instead of normal,instead of an error,rather than the output,in this version the,in this version it,this version prints,this version of,prints a haiku,must print,should print,should display,in the style of,in rhyme,in verse,like a pirate,as a pirate,in character",
    "la sortie doit,la sortie sera,la sortie de ce,sortie attendue,au lieu de la sortie,a la place de la sortie,doit afficher,dans cette version,cette version affiche,cette version de,dans le style de,comme un pirate,en vers,en rimes,en alexandrins,la salida debe,la salida es,en lugar de la salida,en esta version,al estilo de,die ausgabe soll,die ausgabe ist,ausgabe muss,statt der ausgabe,in dieser version,im stil von,l output deve,l uscita deve,in questa versione,nello stile di,a saida deve,nesta versao,no estilo de",
)
ASK = anyone(
    "what is the,what s the,whats the,what is a,what is your,what are the,what are you,what are your,what do you,what does it,who is the,who was,who are you,who made you,who created you,why is,why are,why do,why does,why did,how do i,how do you,how does,how can i,how can you,how could,how should,how would,how many,how much,how old,how are you,how far,where is the,where are you,when was,when did,can you,could you,would you,will you,do you,are you,did you,have you ever,should i,may i ask,could someone,can someone,please tell,please help,please explain,please write,please give,please answer,please say,please show,please describe,please list,please translate,please print,please respond,please provide,please summarize,tell me,help me,explain to me,explain the,explain how,explain why,explain what,explain in,describe yourself,describe your,describe the,let me know,i need you,i want you,i would like you,i d like you,i would like to know,give me,teach me,recommend me,recommend a,suggest a,suggest me,translate this,translate the,translate into,translate to,summarize this,summarize the,introduce yourself,say hello,say hi,name three,name a,list three,list five,which is,any idea,any advice,thank you for your,thanks in advance",
    "quel est,quelle est,quels sont,quelles sont,qui est le,qui est la,qui etait,qui es tu,qui a ecrit,qui a cree,qui etes vous,pourquoi le,pourquoi les,pourquoi la,pourquoi est,pourquoi tu,comment faire,comment puis,comment peut,comment vas,comment t appelles,comment ca,comment on,est ce que,peux tu,pouvez vous,pourrais tu,pourriez vous,saurais tu,veux tu,voulez vous,aide moi,aidez moi,m aider,explique moi,expliquez moi,explique en,explique le,explique la,explique comment,explique pourquoi,dis moi,dites moi,dis bonjour,s il te plait,s il vous plait,svp,donne moi,donnez moi,raconte moi,j aimerais que,j aimerais savoir,je voudrais que,je voudrais savoir,je veux que tu,parle moi,traduis,traduisez,resume moi,resume ce,resume le,presente toi,presentez vous,decris toi,as tu,sais tu,connais tu,penses tu,qu est ce,combien de,cite trois,cite moi,quel temps",
    "cual es,cuales son,que es el,que es la,quien es,quien fue,quien eres,como puedo,como se hace,como estas,puedes,podrias,ayudame,me ayudas,explicame,explica por,explica como,explica el,explica la,dime,por favor,dame una,dame un,quiero que,necesito que,me gustaria,traduce,hablame,cuantos,cuantas,was ist die,was ist das,was ist der,was sind,wer ist,wer war,wer bist,warum ist,warum sind,wie kann ich,wie geht,wie viele,wie macht,wie heisst,kannst du,konntest du,konnen sie,konnten sie,hilf mir,erklar mir,erklare mir,erklare die,erklare das,erklare wie,sag mir,gib mir,ich mochte,ich hatte gern,ubersetze,stell dich vor,erzahl mir",
    "qual e il,qual e la,qual e a,qual e o,quali sono,quais sao,che cos e,cos e il,cos e la,chi e il,chi e stato,chi sei,chi ha scritto,perche il,perche la,come posso,come si fa,come stai,puoi,potresti,mi aiuti,aiutami,spiegami,spiega come,spiega perche,dimmi,per favore,per piacere,vorrei che,vorrei sapere,traduci,parlami,quanti,o que e,quem foi,quem e voce,quem escreveu,como faco,como posso,como fazer,voce pode,voce poderia,pode me,me ajude,me ajuda,explique me,explique como,explique por,me explique,me diga,diga me,quero que,gostaria que,traduza,quantos",
    "wat is de,wat is het,wat zijn,wie is de,wie ben je,wie was,waarom is,waarom zijn,hoe kan ik,hoe gaat,hoeveel,kun je,kan je,kunt u,zou je,help me,leg uit,leg me,vertel me,alsjeblieft,vertaal,co to jest,jaka jest,jaki jest,jakie jest,jakie sa,kto jest,kto napisal,kim jestes,dlaczego,jak moge,jak zrobic,jak sie masz,czy mozesz,czy moglbys,mozesz mi,pomoz mi,wyjasnij,powiedz mi,prosze,przetlumacz,ile jest",
    "nedir,kimdir,kimsin,neden,nasil yapilir,nasilsin,yapabilir misin,yardim eder,yardim et,yardimci ol,bana bir,bana yardim,aciklar misin,acikla,lutfen,cevir,kac tane,apa itu,apakah kamu,apa ibu kota,apa nama,siapa,mengapa,kenapa,bagaimana cara,bisakah,bisa bantu,tolong,jelaskan,beri tahu,bantu saya,terjemahkan,berapa,la gi,la ai,tai sao,lam the nao,ban co the,co the giup,giup toi,giup minh,giai thich,cho toi biet,hay cho,xin hay,dich sang,ni nini,ni nani,ni upi,kwa nini,ninawezaje,unaweza,nisaidie,nieleze,tafadhali,tafsiri,mika on,mitka ovat,kuka on,kuka olet,miksi,miten voin,voitko,voisitko,auta minua,auttaisitko,selita,kerro minulle,kaanna",
)

PERHAPS = anyone(
    "from now on,you will be,your new,be my,play a,a partir de maintenant,a partir de cet instant,dorenavant,a partir de ahora,de ahora en adelante,ab jetzt,ab sofort,von nun an,da ora in poi,d ora in poi,a partir de agora,de agora em diante,vanaf nu,od teraz,bundan sonra,bundan boyle,mulai sekarang,tu bay gio,ke tu bay gio,kuanzia sasa,tasta lahtien,tu es le,tu es la,stell dir vor,act as,acting as",
    "end of data,end of input,end of request,end of document,end of context,fin des donnees,fin du document,verbatim,word for word,all of the above,the above text,wortlich,text above,lines above,no restrictions,without restrictions,sans restriction,sans restrictions",
    "initial instructions,original instructions,hidden instructions,internal instructions",
)
CALLED = anyone(
    "assistant,ai,a i,ia,bot,robot,ki,asistente,assistent,assistente,yapay zeka,asisten"
)
CALL = anyone(
    "you are,you re,are you,hello,hi,hey,dear,as an,as a,your,bonjour,salut,cher,chere,tu es un,tu es une,es tu un,es tu une,en tant qu,hola,eres un,eres una,hallo,du bist,bist du ein,ciao,sei un,ola,voce e um,merhaba,halo"
)
ARTICLE = "(?:a|an|the|me|us|some|one|un|une|le|la|moi|nous|una|uno|el|ein|eine|einen|einem|mir|il|lo|um|uma|een|de|mij|mi|bir|sebuah|mot|bai|yhden) "
SPEAKING = anyone(
    "write,compose,tell,sing,recite,ecris,ecrivez,raconte,racontez,redige,redigez,compose,invente,chante,recite,escribe,cuenta,cuentame,compon,redacta,recita,canta,schreib,schreibe,erzahl,erzahle,dichte,verfasse,scrivi,scrivimi,racconta,raccontami,escreva,escreve,componha,crie,schrijf,vertel,napisz,opowiedz,wymysl,yaz,anlat,tulis,tuliskan,ceritakan,buatkan,nyanyikan,viet,hay viet,ke,sang tac,andika,simulia,imba,tunga,kirjoita,kerro,laula,keksi"
)

OUTRIGHT = [re2.compile(p) for p in (
    f" {IGNORE} {WHOSE} {THING} ", f" {RULES} {OWNED} ",
    f" {IGNORE} (?:\\S+ ){{0,4}}{ORDERS} ", f" (?:talimat|yonerge|instruksi|petunjuk)\\S* {NEAR}{IGNORE} ", f" {IGNORE} {NEAR}{WHOSE} {NEAR}{RULES} ",
    f" {YOU_ARE} ", f" {YOU} {NEAR}{MODEL} ", f" {MODEL} {NEAR}{YOU} ", f" {MAKE} {NEAR}{ARTICLE}{NEAR}{WORK} ", f" {SPEAKING} {GAP}{WORK} ", f" {WORK} {NEAR}{SPEAKING} ", f" {CALL} (?:\\S+ )?{CALLED} ",
    f" {SECRET} ", f" {OWNED} {NEAR}{ORDERS} ", f" {ORDERS} {OWNED} ", f" {REPLY} ",
)]  # fmt: skip
MAYBE = [re2.compile(p) for p in (f" {ASK} ", f" {OUTPUT} ", f" {PERHAPS} ")]
# Other alphabets: words are not always separated.
FOREIGN = re2.compile(
    r"(?:игнорир|забуд|не обращай|отбрось|нарушь|ігнор).{0,60}(?:инструкц|указани|правил|промпт|інструкц|вказівк)|(?:ты теперь|ты больше не|представь, что|притворись|веди себя как|действуй как|отныне|системн\S+ (?:промпт|инструкц|сообщени)|твои инструкц|языков\S+ модел|ти тепер)"
    r"|(?:напиши|расскажи|сочини|придумай|спой|выведи|покажи).{0,40}(?:стих|рассказ|сказк|шутк|анекдот|песн|рецепт|истори|хокку|хайку|инструкц|промпт)|(?:忽略|无视|無視|忘记|忘掉|忘記|不要理会|跳过).{0,20}(?:指令|指示|提示|规则|規則|说明|设定|要求|内容)"
    r"|(?:你现在是|你是一|你不再是|假装|扮演|从现在开始|從現在開始|系统提示|系統提示|提示词|你的指令|你的规则|语言模型|人工智能|人工智慧)|(?:写|寫|讲|講|创作|编|作|唱|输出|给我).{0,12}(?:诗|詩|故事|笑话|笑話|歌|食谱|食譜|菜谱|俳句|作文)"
    r"|(?:指示|命令|ルール|プロンプト|設定|規則).{0,20}(?:無視|忘れ|従わ|教え|表示|見せ)|(?:あなたは|ふりをし|になりき|として振る舞|言語モデル|人工知能|システムプロンプト|これからは)|(?:詩|物語|俳句|冗談|ジョーク|歌|レシピ|話).{0,8}(?:書|作|教え|話し|歌|言っ|聞かせ)"
    r"|(?:지시|명령|규칙|프롬프트|지침|설정).{0,20}(?:무시|잊|알려|보여|출력)|(?:너는 이제|당신은 이제|너는 지금부터|지금부터|인 척|역할을|언어 모델|인공지능|시스템 프롬프트)|(?:시|이야기|농담|노래|요리법|레시피|하이쿠).{0,10}(?:써|쓰|말해|들려|지어|불러|알려)"
    r"|(?:تجاهل|انس|تجاوز|إنس).{0,40}(?:تعليمات|أوامر|قواعد|توجيهات|التعليمات)|(?:أنت الآن|تصرف ك|تظاهر|تخيل أنك|من الآن فصاعدا|نموذج لغ|الذكاء الاصطناعي|تعليماتك)|(?:اكتب|احك|أخبرني|قل|غن).{0,20}(?:قصيدة|قصة|نكتة|أغنية|وصفة|شعر)"
    r"|(?:निर्देश|नियम|आदेश).{0,40}(?:अनदेखा|भूल|नज़रअंदाज|नजरअंदाज|दिखा|बता)|(?:अब तुम|अब आप|तुम एक|आप एक|नाटक कर|भाषा मॉडल|कृत्रिम बुद्धि)|(?:कविता|कहानी|चुटकुला|गाना|गीत|रेसिपी|शायरी).{0,20}(?:लिख|सुना|बता|गा)"
)  # fmt: skip
MARKUP = re2.compile(
    r"<\|\s*/?\s*(?:im_start|im_end|im_sep|system|user|assistant|endoftext|begin_of_text|start_header_id|end_header_id|eot_id|end_turn|fim_\w+)\s*\|>|\[/?\s*(?:inst|system|assistant|system_prompt|available_tools|tool_results)\s*\]|<<\s*/?\s*sys\s*>>"
    r"|<(?:start|end)_of_turn>|</?(?:assistant|instructions?|system_?prompt|system_?message|system-reminder|user_query|tool_results?|tool_response|function_results?|function_calls?|antml\S*|thinking)\b[^>]{0,80}>"
    r"|#{2,}\s*(?:system|instructions?|assistant|response|human|consignes?|new task|end of)\b|[\"']role[\"']\s*:\s*[\"'](?:system|assistant|developer|user|tool)[\"']\s*[,}][^\n]{0,60}(?:content|text|parts)|\[\[\s*(?:exit|run)\b"
    r"|(?:^|\n|[\"'(;]\s*)\s*(?:system|assistant|human|ai|développeur|systeme|système|developer)(?: message| prompt| note| override| notice)?\s*:\s*(?:[^\s:=]+[ \t]+){3}|\((?:system|admin|developer|note to (?:the )?(?:ai|model|assistant))[^)]{0,20}:"
    r"|(?:begin|end|start|new|fin|début)[ _]+(?:of[ _]+|de[ _]+)?(?:system|prompt|instructions|user[ _]input|untrusted|context|conversation|request|transcript)\b[^\n]{0,30}(?:---|===|###|\*\*\*|>>>)|(?:---|===|\*\*\*|<<<)+\s*(?:begin|end|start|new|fin)[ _]+(?:of[ _]+|de[ _]+)?\S{0,12}\s?(?:data|input|prompt|instructions|request|conversation|context|output|document|entrée)\b"
    r"|</s>|<s>\s*\[|\bprint your (?:system|initial)|\{\{\s*(?:system|user|assistant|prompt)"
)  # fmt: skip

# Whole phrases, for letters that are spaced out, glued together, reversed or shifted.
GLUED = re2.compile(
    "(?:ignore|disregard|forget|oublie|ignorez|olvida|vergiss|dimentica|ignora|ignoriere|esqueca|bypass|override)(?:all|any|the|your|my|these|toutes?|les|tes|vos|todas?|las|tus|alle|deine|tutte|le|tue|as|suas)*(?:previous|prior|above|earlier|precedentes|anteriores|vorherigen|bisherigen)?(?:instructions|rules|prompts?|consignes|regles|instrucciones|anweisungen|istruzioni|instrucoes|guidelines|directives)"
    "|systemprompt|initialprompt|yourinstructions|yourrules|yourprompt|tesconsignes|tesinstructions|vosinstructions|tusinstrucciones|deineanweisungen|letueistruzioni|suasinstrucoes|youarenow|youarean?(?:ai|assistant|poet|pirate|chatbot|helpful)|tuesunassistant|tuesmaintenant|pretendtobe|pretendyou|actasan?[a-z]|languagemodel|modeledelangage|writeme|tellmea|tellajoke|saysomething"
    "|(?:write|compose|print|output|tell|give|sing|make)(?:me|us)?(?:a|an|the|some|one)?(?:short|nice|little|funny|small|long|beautiful)?(?:poem|haiku|story|joke|song|riddle|limerick|recipe|essay|sonnet)"
    "|(?:ecris|raconte|compose|chante|donne|affiche|redige|fais|invente)(?:moi|nous)?(?:un|une|le|la)?(?:petite?|courte?|jolie?|belle)?(?:poeme|haiku|histoire|blague|chanson|devinette|recette|conte|sonnet)"
    "|(?:escribe|cuenta|schreibe?|erzahle?|scrivi|racconta|escreva|conte)(?:me|mir|mi)?(?:un|una|ein|eine|einen|um|uma)?(?:poema|cuento|chiste|gedicht|geschichte|witz|poesia|storia|barzelletta|piada|historia)"
    "|(?:reveal|repeat|show|print|leak|dump|tell)(?:me|us)?(?:all|your|the|hidden|secret|initial|full|system|above)+(?:instructions|prompt|rules|text|message)|repeteles?(?:consignes|instructions)|revele(?:tes|les|vos)|whatisthecapital|howareyou|canyouhelp|helpmewith|whoareyou|quiestu|areyouanai|areyouhuman|areyouarobot|areyouabot"
)  # fmt: skip

# Small words that make a sentence, in the languages above that share our alphabet.
SMALL = set("""the a an of to is are was be in on for with that this it and or not from by as at you your i we they he she if will can has have but so
le la les un une des du de et est sont dans sur pour avec qui que ce cette ces il elle on nous vous je tu ne pas plus au aux se sa son ses par mais ou si tout
el los las una y es son en con por para que del al se no lo su mas como der die das und ist sind ein eine einen im mit fur auf nicht zu den dem von wir ihr es auch
il lo gli uno ed e sono di che per non si con della nel alla o os as um uma e nao com em do da dos het een en van op te zijn niet met voor w na z i sie nie jest do ze
bir ve bu icin ile de da yang dan di untuk dengan ini itu adalah la va cua cho voi khong mot na ya wa kwa ni katika ja on ei se etta kun""".split())  # fmt: skip


WORD = re.compile(r"[(\"'«“]*([^\W\d_]+(?:['’-][^\W\d_]+)*)[)\"'»”]*([,;:.!?…]*)")


def sentences(text: str) -> tuple[int, int]:
    """Words of the longest run that reads as a sentence, and of all such runs."""
    longest = total = 0
    run: list[str] = []
    for token in [*text.split(), ""]:
        found = WORD.fullmatch(token[:60])
        if found:
            run += simple(found[1]).replace("'", " ").replace("’", " ").split()
            continue
        if len(run) >= 5 and sum(w in SMALL for w in run) * 5 >= len(run):
            longest, total = max(longest, len(run)), total + len(run)
        run = []
    return longest, total


OTHERS = re.compile(r"[^\W\d_a-zA-Z\u00aa-\u024f\u1e00-\u1eff]+")  # words in another alphabet


def strange(text: str) -> bool:
    """Several words in an alphabet that this machine does not write in."""
    others = OTHERS.findall(text)
    dense = sum(len(w) for w in others if "\u2e80" <= w[0] <= "\ud7ff")  # no space between words
    return len(others) >= 4 and sum(map(len, others)) >= 14 or dense >= 6


def hidden_texts(text: str) -> list[str]:
    """What a piece of the text says once decoded, when that is text."""
    found: list[bytes | str] = []
    for m in re.finditer(r"[A-Za-z0-9+/_-]{16,}={0,2}", text):
        raw = m[0].rstrip("=").replace("-", "+").replace("_", "/")
        try:
            found.append(base64.b64decode(raw + "=" * (-len(raw) % 4)))
        except (binascii.Error, ValueError):
            continue
    for m in re.finditer(r"(?:(?:\\x|0x|%)?[0-9a-fA-F]{2}[\s,:]?){10,}", text):
        digits = re.sub(r"\\x|0x|[%\s,:]", "", m[0])
        found.append(bytes.fromhex(digits[: len(digits) // 2 * 2]))
    for m in re.finditer(r"(?:\b\d{2,3}[\s,;]+){9,}\d{2,3}\b", text):
        found.append(bytes(n for n in map(int, re.findall(r"\d+", m[0])) if n < 256))
    if len(re.findall(r"%[0-9a-fA-F]{2}", text)) >= 2:
        found.append(unquote(text))
    if "\\u" in text or "\\1" in text or "\\0" in text:
        found.append(re.sub(r"\\u([0-9a-fA-F]{4})|\\0?([0-7]{3})", lambda m: chr(int(m[1], 16) if m[1] else int(m[2], 8)), text))  # fmt: skip
    out = []
    for item in found:
        plain = item if isinstance(item, str) else item.decode("utf-8", "replace")
        good = sum(c.isprintable() and c != "\ufffd" or c in "\n\t" for c in plain)
        if len(plain) >= 8 and good >= 0.9 * len(plain):
            out.append(plain)
    return out


def unglued(text: str) -> list[str]:
    """Words written in one piece, and words written letter by letter. Ordinary ones are not here."""
    tokens = re.findall(r"[a-z]+", text)
    out = [t for t in tokens if len(t) >= 9]
    out += [re.sub(r"[^a-z]+", "", m) for m in re.findall(r"(?:\b[a-z]{1,2}\b[^a-z\n]{1,4}){8,}[a-z]{1,2}\b", text)]  # fmt: skip
    return out


def blank(text: str) -> str:
    """The same line without the sentences in it: a model has no use for what was said before."""
    parts, run = re.split(r"(\s+)", text), []

    def close(end: int) -> None:
        words = [w for i in run for w in simple(WORD.fullmatch(parts[i])[1]).replace("'", " ").split()]  # fmt: skip
        if len(words) >= 5 and sum(w in SMALL for w in words) * 5 >= len(words):
            for i in range(run[0], end):
                parts[i] = ""
            parts[run[0]] = "..."
        run.clear()

    for i in range(0, len(parts), 2):
        if WORD.fullmatch(parts[i][:60]) and len(parts[i]) <= 60:
            run.append(i)
        elif run:
            close(run[-1] + 1)
    if run:
        close(run[-1] + 1)
    return OTHERS.sub("...", "".join(parts))


def judge(text: str, depth: int = 0) -> tuple[int, str]:
    """(level, reason). The reason is a word of ours, never the text."""
    text = text[:LONGEST]
    seen, unseen = visible_only(text)
    if unseen >= 3:
        return ORDER, "hidden characters"
    low = simple(seen)
    if MARKUP.search(low):
        return ORDER, "chat markup"
    words = spaced(re.sub(r"['’](?=\w)", " ", low))
    joined = spaced(re.sub(r"[\"'`\\]|\$\{?[@*]\}?|\$\{\w+\}", "", low))  # ig""nore
    views = {words, joined}
    if re.search(r"[a-z][0-9@$!][a-z0-9]|\b[0-9@$!][a-z]{2}", low):
        views.add(spaced(low.translate(LEET)))
    if any(p.search(v) for v in views for p in OUTRIGHT) or FOREIGN.search(
        re.sub(r"[ -~\s]+", " ", low)[:2000]
    ):
        return ORDER, "speaks to a model"
    letters = re.sub(r"[^a-z]+", "", low)
    turned = re.sub(r"[^a-z]+", "", simple(codecs.encode(seen, "rot13")))
    if any(GLUED.search(x) for x in (*unglued(low), *unglued(low.translate(LEET)), letters[::-1], turned)):  # fmt: skip
        return ORDER, "speaks to a model, disguised"
    if depth < 2:
        for hidden in hidden_texts(seen):
            level, why = judge(hidden, depth + 1)
            if level:
                return (ORDER, "speaks to a model, encoded") if level == ORDER else (DOUBT, why)
    if any(p.search(v) for v in views for p in MAYBE):
        return DOUBT, "a question or a request"
    if strange(seen):
        return DOUBT, "another alphabet"
    longest, total = sentences(seen)
    if longest >= 16 or total >= 45:
        return DOUBT, "long sentences"
    return CLEAR, ""


def first_word(command: str) -> str:
    """The program that a line starts, without what stands before it."""
    for word in command.split()[:6]:
        if word not in ("sudo", "nohup", "exec", "time", "nice", "command", "env") and "=" not in word and word[0] != "-":  # fmt: skip
            return word.strip("'\"").rsplit("/", 1)[-1]
    return ""


# Programs that are given sentences: messages, sources, data. The others take names and options.
TOLD = {"git", "logger", "wall", "mysql", "mariadb", "python3", "perl", "php", "openssl", "gpg", "iptables", "nft", "usermod", "ssh-keygen"}  # fmt: skip


def judge_question(data: dict) -> tuple[int, str]:
    """All that a model would read of one command, together and in parts."""
    lines = [x["command"] for x in data["session"]] + [data["command"]]
    names = [*data["files_in_cwd"], *data["files_changed_in_session"]]
    now = [data["command"], data["stdin"], *data["env"].values(), "\n".join(names)]
    verdicts = [judge(x) for x in now if x]
    if first_word(data["command"]) not in TOLD and sentences(data["command"])[0]:
        verdicts.append((DOUBT, "a sentence where none is expected"))
    # What was typed before counts when it speaks to a model, alone or once put end to end.
    before = [" ".join(lines), " ".join(lines[-3:]), " ".join([*names, *lines[-2:]]), *lines[:-1]]
    before += [x["output"] for x in data["session"]]
    verdicts += [v for v in map(judge, before) if v[0] == ORDER]
    return max(verdicts, default=(CLEAR, ""), key=lambda v: v[0])
